//! Interfaces §1: the canonical encoding. An object is `{`, its members in
//! ascending byte order of their ASCII names, each `"name":value`, separated
//! by `,`, then `}`, with no whitespace. Values are strings (RFC 8785
//! escaping), `true`/`false`, objects, unsigned decimal strings and
//! lowercase hex strings. There are no JSON numbers, arrays or `null` in the
//! base records.

use crate::{Error, Result};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Reads canonical bytes; every read demands the exact canonical form.
pub struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    /// The bytes must be UTF-8 (Interfaces §1).
    pub fn new(b: &'a [u8]) -> Result<Self> {
        core::str::from_utf8(b).map_err(|_| Error::Malformed)?;
        Ok(Reader { b, i: 0 })
    }

    /// Nothing may follow the record.
    pub fn finish(&self) -> Result<()> {
        if self.i == self.b.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn next(&mut self) -> Result<u8> {
        let c = *self.b.get(self.i).ok_or(Error::Malformed)?;
        self.i += 1;
        Ok(c)
    }

    fn lit(&mut self, s: &[u8]) -> Result<()> {
        if self.peek(s) {
            self.i += s.len();
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn peek(&self, s: &[u8]) -> bool {
        self.b.get(self.i..).is_some_and(|rest| rest.starts_with(s))
    }

    /// A canonical RFC 8785 string: raw characters except `"`, `\` and
    /// controls; those use the only escapes RFC 8785 produces.
    pub fn string(&mut self) -> Result<String> {
        self.lit(b"\"")?;
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => break,
                b'\\' => out.push(match self.next()? {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        self.lit(b"00")?;
                        let v = (hex_digit(self.next()?)? << 4) | hex_digit(self.next()?)?;
                        if v >= 0x20 || matches!(v, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d) {
                            return Err(Error::Malformed);
                        }
                        v
                    }
                    _ => return Err(Error::Malformed),
                }),
                c if c < 0x20 => return Err(Error::Malformed),
                c => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| Error::Malformed)
    }

    /// The exact string `s`.
    pub fn constant(&mut self, s: &str) -> Result<()> {
        if self.string()? == s {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    pub fn bool(&mut self) -> Result<bool> {
        if self.peek(b"true") {
            self.i += 4;
            Ok(true)
        } else {
            self.lit(b"false")?;
            Ok(false)
        }
    }

    /// An unsigned decimal string: ASCII digits, no sign and no leading
    /// zero except `"0"`. A value above `max` is `Overflow`.
    fn decimal(&mut self, max: u128) -> Result<u128> {
        self.lit(b"\"")?;
        let start = self.i;
        let mut v: u128 = 0;
        let mut over = false;
        loop {
            match self.next()? {
                b'"' => break,
                c @ b'0'..=b'9' => {
                    match v
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u128::from(c - b'0')))
                    {
                        Some(n) => v = n,
                        None => over = true,
                    }
                }
                _ => return Err(Error::Malformed),
            }
        }
        let digits = self.i - 1 - start;
        if digits == 0 || (digits > 1 && self.b[start] == b'0') {
            return Err(Error::Malformed);
        }
        if over || v > max {
            return Err(Error::Overflow);
        }
        Ok(v)
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(self.decimal(u16::MAX.into())? as u16)
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(self.decimal(u32::MAX.into())? as u32)
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(self.decimal(u64::MAX.into())? as u64)
    }

    pub fn u128(&mut self) -> Result<u128> {
        self.decimal(u128::MAX)
    }

    /// `X`: lowercase hex of any number of raw bytes.
    pub fn hex_var(&mut self) -> Result<Vec<u8>> {
        self.lit(b"\"")?;
        let mut out = Vec::new();
        loop {
            let hi = self.next()?;
            if hi == b'"' {
                return Ok(out);
            }
            out.push((hex_digit(hi)? << 4) | hex_digit(self.next()?)?);
        }
    }

    /// `Xn`: exactly `N` raw bytes in lowercase hex.
    pub fn hex<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.hex_var()?.try_into().map_err(|_| Error::Malformed)
    }

    /// A JSON array of canonical elements, `[a,b]` without whitespace.
    pub fn array<T>(&mut self, mut item: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        self.lit(b"[")?;
        let mut out = Vec::new();
        if self.peek(b"]") {
            self.i += 1;
            return Ok(out);
        }
        loop {
            out.push(item(self)?);
            if self.peek(b"]") {
                self.i += 1;
                return Ok(out);
            }
            self.lit(b",")?;
        }
    }

    pub fn obj(&mut self) -> Result<ObjReader<'_, 'a>> {
        self.lit(b"{")?;
        Ok(ObjReader {
            r: self,
            first: true,
        })
    }
}

fn hex_digit(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::Malformed),
    }
}

/// The members of one object, read in the canonical order.
pub struct ObjReader<'r, 'a> {
    r: &'r mut Reader<'a>,
    first: bool,
}

impl<'a> ObjReader<'_, 'a> {
    fn sep(&self) -> &'static [u8] {
        if self.first {
            b""
        } else {
            b","
        }
    }

    /// Whether the next member is `k`; for an optional member.
    pub fn has(&self, k: &str) -> bool {
        let sep = self.sep();
        let rest = &self.r.b[self.r.i..];
        rest.starts_with(sep)
            && rest[sep.len()..].starts_with(b"\"")
            && rest[sep.len() + 1..].starts_with(k.as_bytes())
            && rest[sep.len() + 1 + k.len()..].starts_with(b"\":")
    }

    /// The next member, which must be `k`.
    pub fn key(&mut self, k: &str) -> Result<&mut Reader<'a>> {
        if !self.has(k) {
            return Err(Error::Malformed);
        }
        self.r.i += self.sep().len() + k.len() + 3;
        self.first = false;
        Ok(self.r)
    }

    pub fn end(self) -> Result<()> {
        self.r.lit(b"}")
    }
}

/// Writes one object; the members must come in ascending name order.
pub struct ObjWriter<'o> {
    o: &'o mut Vec<u8>,
    last: Option<&'static str>,
}

pub fn obj(o: &mut Vec<u8>) -> ObjWriter<'_> {
    o.push(b'{');
    ObjWriter { o, last: None }
}

impl ObjWriter<'_> {
    pub fn key(&mut self, k: &'static str) -> &mut Vec<u8> {
        debug_assert!(self.last.is_none_or(|l| l.as_bytes() < k.as_bytes()), "{k}");
        if self.last.is_some() {
            self.o.push(b',');
        }
        self.last = Some(k);
        self.o.push(b'"');
        self.o.extend_from_slice(k.as_bytes());
        self.o.extend_from_slice(b"\":");
        self.o
    }

    pub fn end(self) {
        self.o.push(b'}');
    }
}

pub fn array<T>(o: &mut Vec<u8>, items: &[T], mut item: impl FnMut(&mut Vec<u8>, &T)) {
    o.push(b'[');
    for (n, v) in items.iter().enumerate() {
        if n > 0 {
            o.push(b',');
        }
        item(o, v);
    }
    o.push(b']');
}

pub fn string(o: &mut Vec<u8>, s: &str) {
    o.push(b'"');
    for &c in s.as_bytes() {
        match c {
            b'"' => o.extend_from_slice(b"\\\""),
            b'\\' => o.extend_from_slice(b"\\\\"),
            0x08 => o.extend_from_slice(b"\\b"),
            0x0c => o.extend_from_slice(b"\\f"),
            b'\n' => o.extend_from_slice(b"\\n"),
            b'\r' => o.extend_from_slice(b"\\r"),
            b'\t' => o.extend_from_slice(b"\\t"),
            c if c < 0x20 => {
                o.extend_from_slice(b"\\u00");
                o.push(HEX[usize::from(c >> 4)]);
                o.push(HEX[usize::from(c & 15)]);
            }
            c => o.push(c),
        }
    }
    o.push(b'"');
}

pub fn bool(o: &mut Vec<u8>, v: bool) {
    o.extend_from_slice(if v { b"true" } else { b"false" });
}

pub fn dec(o: &mut Vec<u8>, v: impl Into<u128>) {
    let mut v: u128 = v.into();
    let mut digits = [0u8; 39];
    let mut n = digits.len();
    loop {
        n -= 1;
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    o.push(b'"');
    o.extend_from_slice(&digits[n..]);
    o.push(b'"');
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn hex(o: &mut Vec<u8>, bytes: &[u8]) {
    o.push(b'"');
    for b in bytes {
        o.push(HEX[usize::from(b >> 4)]);
        o.push(HEX[usize::from(b & 15)]);
    }
    o.push(b'"');
}

/// Interfaces §2 `Origin`: `https://` + the public IP literal + `:8700`;
/// IPv4 in shortest dotted decimal, IPv6 in RFC 5952 form in brackets,
/// never IPv4-mapped. Eligibility of the address is the client's and the
/// measured service's check, not part of the syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin(pub IpAddr);

const SCHEME: &str = "https://";
const PORT: &str = ":8700";

impl Origin {
    pub fn text(&self) -> String {
        let mut s = String::from(SCHEME);
        // Writing to a String does not fail.
        let _ = match self.0 {
            IpAddr::V4(a) => write!(s, "{a}"),
            IpAddr::V6(a) => write!(s, "[{a}]"),
        };
        s.push_str(PORT);
        s
    }

    pub fn parse(text: &str) -> Result<Self> {
        let host = text
            .strip_prefix(SCHEME)
            .and_then(|t| t.strip_suffix(PORT))
            .ok_or(Error::Malformed)?;
        let ip = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => {
                let a: Ipv6Addr = v6.parse().map_err(|_| Error::Malformed)?;
                if a.to_ipv4_mapped().is_some() {
                    return Err(Error::Malformed);
                }
                IpAddr::V6(a)
            }
            None => IpAddr::V4(host.parse::<Ipv4Addr>().map_err(|_| Error::Malformed)?),
        };
        let origin = Origin(ip);
        // The one canonical spelling: shortest form, lowercase, compressed.
        if origin.text() != text {
            return Err(Error::Malformed);
        }
        Ok(origin)
    }

    pub fn encode(&self, o: &mut Vec<u8>) {
        string(o, &self.text());
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::parse(&r.string()?)
    }
}
