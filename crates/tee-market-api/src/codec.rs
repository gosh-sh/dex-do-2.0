use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    Invalid,
    Trailing,
}

pub trait Encode {
    fn encode(&self, out: &mut Vec<u8>);

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }

    /// G12: one call body is one ABI `bytes` value. State and nested values
    /// use `to_bytes`; calls prepend the byte length exactly once.
    fn to_body(&self) -> Vec<u8> {
        crate::k1::abi_bytes(&self.to_bytes())
    }
}

pub trait Decode: Sized {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError>;

    fn from_bytes(raw: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(raw);
        let value = Self::decode(&mut r)?;
        if !r.is_empty() {
            return Err(DecodeError::Trailing);
        }
        Ok(value)
    }

    fn from_body(body: &[u8]) -> Result<Self, DecodeError> {
        Self::from_bytes(body_bytes(body)?)
    }
}

/// The sole ABI `bytes` argument of a call. A short length, mismatched
/// length, or trailing bytes are malformed rather than another call form.
pub fn body_bytes(body: &[u8]) -> Result<&[u8], DecodeError> {
    let mut reader = Reader::new(body);
    let len: u32 = reader.get()?;
    let raw = reader.bytes(len as usize)?;
    if !reader.is_empty() {
        return Err(DecodeError::Trailing);
    }
    Ok(raw)
}

pub struct Reader<'a> {
    raw: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn peek(&self, n: usize) -> Option<&'a [u8]> {
        self.raw.get(self.pos..self.pos.checked_add(n)?)
    }

    pub fn new(raw: &'a [u8]) -> Self {
        Reader { raw, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos == self.raw.len()
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.raw.len() - self.pos
    }

    pub fn bytes(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(len).ok_or(DecodeError::Truncated)?;
        let out = self.raw.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    #[inline(never)]
    pub fn fill(&mut self, out: &mut [u8]) -> Result<(), DecodeError> {
        out.copy_from_slice(self.bytes(out.len())?);
        Ok(())
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        self.fill(&mut out)?;
        Ok(out)
    }

    pub fn get<T: Decode>(&mut self) -> Result<T, DecodeError> {
        T::decode(self)
    }
}

macro_rules! int {
    ($($t:ty),*) => {$(
        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
        }

        impl Decode for $t {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                Ok(<$t>::from_le_bytes(r.array()?))
            }
        }
    )*};
}

int!(u8, u16, u32, u64, u128);

impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u8).encode(out);
    }
}

impl Decode for bool {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.get::<u8>()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Invalid),
        }
    }
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        r.array()
    }
}

impl<const N: usize> Encode for [u32; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        for v in self {
            v.encode(out);
        }
    }
}

impl<const N: usize> Decode for [u32; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut a = [0u32; N];
        for v in &mut a {
            *v = r.get()?;
        }
        Ok(a)
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => 0u8.encode(out),
            Some(v) => {
                1u8.encode(out);
                v.encode(out);
            }
        }
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.get::<u8>()? {
            0 => Ok(None),
            1 => Ok(Some(r.get()?)),
            _ => Err(DecodeError::Invalid),
        }
    }
}

impl<T: Encode> Encode for Vec<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.len() as u32).encode(out);
        for item in self {
            item.encode(out);
        }
    }
}

impl<T: Decode> Decode for Vec<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let len: u32 = r.get()?;
        let mut out = Vec::new();
        for _ in 0..len {
            out.push(r.get()?);
        }
        Ok(out)
    }
}

pub trait Fixed: Sized {
    const LEN: usize;
    fn read(b: &[u8]) -> Self;
}

impl<const N: usize> Fixed for [u8; N] {
    const LEN: usize = N;
    fn read(b: &[u8]) -> Self {
        let mut a = [0u8; N];
        a.copy_from_slice(&b[..N]);
        a
    }
}

macro_rules! fixed_int {
    ($($t:ty),*) => {$(
        impl Fixed for $t {
            const LEN: usize = core::mem::size_of::<$t>();
            fn read(b: &[u8]) -> Self {
                <$t>::from_le_bytes(Fixed::read(b))
            }
        }
    )*};
}

fixed_int!(u8, u16, u32, u64, u128);

impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
        self.1.encode(out);
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok((r.get()?, r.get()?))
    }
}
