use alloc::vec::Vec;

const MAX_DEPTH: u8 = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Null,
    Bool(bool),
    Num(u64),
    Str(Vec<u8>),
    Arr(Vec<Value>),
    Obj(Vec<(Vec<u8>, Value)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub kind: Kind,
}

struct Parser<'a> {
    b: &'a [u8],
    at: usize,
    ordered: bool,
}

pub fn parse(b: &[u8]) -> Option<Value> {
    parse_with_order(b, false)
}

/// Message objects use strictly increasing UTF-8 field names at every depth.
/// Stored data and trusted construction inputs retain the ordinary parser.
pub fn parse_ordered(b: &[u8]) -> Option<Value> {
    parse_with_order(b, true)
}

fn parse_with_order(b: &[u8], ordered: bool) -> Option<Value> {
    let mut p = Parser { b, at: 0, ordered };
    let v = p.value(0)?;
    p.ws();
    (p.at == b.len()).then_some(v)
}

pub fn abi(body: &[u8]) -> Option<Value> {
    let len = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
    let raw = body.get(4..).filter(|r| r.len() == len)?;
    parse_ordered(raw)
}

fn hex_digit(c: u8) -> Option<u16> {
    match c {
        b'0'..=b'9' => Some(u16::from(c - b'0')),
        b'a'..=b'f' => Some(u16::from(c - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(c - b'A' + 10)),
        _ => None,
    }
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.at) == Some(&c) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn word(&mut self, w: &[u8]) -> Option<()> {
        let end = self.at.checked_add(w.len())?;
        (self.b.get(self.at..end)? == w).then(|| self.at = end)
    }

    fn u16_escape(&mut self) -> Option<u16> {
        let d = self.b.get(self.at..self.at + 4)?;
        self.at += 4;
        d.iter()
            .try_fold(0u16, |acc, c| Some(acc << 4 | hex_digit(*c)?))
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        if !self.eat(b'"') {
            return None;
        }
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.at)?;
            self.at += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.at)?;
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hi = self.u16_escape()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                if self.b.get(self.at..self.at + 2)? != b"\\u" {
                                    return None;
                                }
                                self.at += 2;
                                let lo = self.u16_escape()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return None;
                                }
                                0x10000
                                    + ((u32::from(hi) - 0xd800) << 10)
                                    + (u32::from(lo) - 0xdc00)
                            } else if (0xdc00..0xe000).contains(&hi) {
                                return None;
                            } else {
                                u32::from(hi)
                            };
                            push_char(&mut out, char::from_u32(code)?);
                        }
                        _ => return None,
                    }
                }
                0..=0x1f => return None,
                0x20..=0x7f => out.push(c),
                _ => {
                    let start = self.at - 1;
                    let len = match c {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return None,
                    };
                    let end = start.checked_add(len)?;
                    let s = core::str::from_utf8(self.b.get(start..end)?).ok()?;
                    out.extend_from_slice(s.as_bytes());
                    self.at = end;
                }
            }
        }
        Some(out)
    }

    fn value(&mut self, depth: u8) -> Option<Value> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        let start = self.at;
        let kind = match *self.b.get(self.at)? {
            b'n' => self.word(b"null").map(|_| Kind::Null)?,
            b't' => self.word(b"true").map(|_| Kind::Bool(true))?,
            b'f' => self.word(b"false").map(|_| Kind::Bool(false))?,
            b'"' => Kind::Str(self.string()?),
            b'0'..=b'9' => {
                let first = self.b[self.at];
                let mut n: u64 = 0;
                while let Some(d @ b'0'..=b'9') = self.b.get(self.at) {
                    n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
                    self.at += 1;
                }
                if first == b'0' && self.at - start > 1 {
                    return None;
                }
                if matches!(self.b.get(self.at), Some(b'.' | b'e' | b'E')) {
                    return None;
                }
                Kind::Num(n)
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if !self.eat(b']') {
                    loop {
                        items.push(self.value(depth + 1)?);
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return None;
                        }
                    }
                }
                Kind::Arr(items)
            }
            b'{' => {
                self.at += 1;
                let mut fields: Vec<(Vec<u8>, Value)> = Vec::new();
                if !self.eat(b'}') {
                    loop {
                        let key = self.string()?;
                        let invalid_name = if self.ordered {
                            fields.last().is_some_and(|(previous, _)| previous >= &key)
                        } else {
                            fields.iter().any(|(k, _)| *k == key)
                        };
                        if invalid_name || !self.eat(b':') {
                            return None;
                        }
                        fields.push((key, self.value(depth + 1)?));
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return None;
                        }
                    }
                }
                Kind::Obj(fields)
            }
            _ => return None,
        };
        Some(Value { kind })
    }
}

impl Value {
    pub fn fields<const N: usize>(&self, names: [&str; N]) -> Option<[&Value; N]> {
        let Kind::Obj(fields) = &self.kind else {
            return None;
        };
        if fields.len() != N {
            return None;
        }
        let mut out: [Option<&Value>; N] = [None; N];
        for (key, value) in fields {
            let i = names.iter().position(|n| n.as_bytes() == key.as_slice())?;
            out[i] = Some(value);
        }
        let mut done = [&fields.first()?.1; N];
        for (slot, v) in done.iter_mut().zip(out) {
            *slot = v?;
        }
        Some(done)
    }

    pub fn num(&self) -> Option<u64> {
        match self.kind {
            Kind::Num(n) => Some(n),
            _ => None,
        }
    }

    pub fn u32_at_least(&self, min: u32) -> Option<u32> {
        u32::try_from(self.num()?).ok().filter(|n| *n >= min)
    }

    pub fn str(&self) -> Option<&[u8]> {
        match &self.kind {
            Kind::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self.kind, Kind::Null)
    }

    pub fn is_bool(&self) -> bool {
        matches!(self.kind, Kind::Bool(_))
    }

    pub fn strings(&self) -> Option<Vec<&[u8]>> {
        match &self.kind {
            Kind::Arr(items) => items.iter().map(Value::str).collect(),
            _ => None,
        }
    }

    pub fn hex<const N: usize>(&self) -> Option<[u8; N]> {
        hex_bytes(self.str()?)
    }

    pub fn compact(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut Vec<u8>) {
        match &self.kind {
            Kind::Obj(fields) => {
                let mut order: Vec<usize> = (0..fields.len()).collect();
                order.sort_unstable_by(|a, b| fields[*a].0.cmp(&fields[*b].0));
                out.push(b'{');
                for (i, index) in order.into_iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    let (key, value) = &fields[index];
                    write_str(key, out);
                    out.push(b':');
                    value.write_canonical(out);
                }
                out.push(b'}');
            }
            Kind::Arr(items) => {
                out.push(b'[');
                for (i, value) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    value.write_canonical(out);
                }
                out.push(b']');
            }
            _ => self.write(out),
        }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        match &self.kind {
            Kind::Null => out.extend_from_slice(b"null"),
            Kind::Bool(true) => out.extend_from_slice(b"true"),
            Kind::Bool(false) => out.extend_from_slice(b"false"),
            Kind::Num(n) => write_num(*n, out),
            Kind::Str(s) => write_str(s, out),
            Kind::Arr(items) => {
                out.push(b'[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    v.write(out);
                }
                out.push(b']');
            }
            Kind::Obj(fields) => {
                out.push(b'{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_str(k, out);
                    out.push(b':');
                    v.write(out);
                }
                out.push(b'}');
            }
        }
    }
}

pub fn write_num(n: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut v = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

pub fn write_str(s: &[u8], out: &mut Vec<u8>) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &c in s {
        match c {
            b'"' | b'\\' => {
                out.push(b'\\');
                out.push(c);
            }
            0..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(DIGITS[usize::from(c >> 4)]);
                out.push(DIGITS[usize::from(c & 15)]);
            }
            _ => out.push(c),
        }
    }
    out.push(b'"');
}

pub fn write_hex(raw: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    tee_market_api::k1::hex(raw, out);
    out.push(b'"');
}

pub fn hex_bytes<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(s.chunks(2)) {
        let d = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *o = d(pair[0])? << 4 | d(pair[1])?;
    }
    Some(out)
}

pub fn hex_vec(s: &[u8]) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.chunks(2)
        .map(|p| hex_bytes::<1>(p).map(|b| b[0]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_decode_escapes_and_utf8_and_reject_bad_encodings() {
        let mut src = br#"["open\u0072outer","\"\\\/\n","\ud83d\ude00",""#.to_vec();
        src.extend_from_slice("\u{430}".as_bytes());
        src.extend_from_slice(br#""]"#);
        let v = parse(&src).unwrap();
        let s = v.strings().unwrap();
        assert_eq!(s[0], b"openrouter");
        assert_eq!(s[1], b"\"\\/\n");
        assert_eq!(s[2], "\u{1f600}".as_bytes());
        assert_eq!(s[3], "\u{430}".as_bytes());
        for bad in [
            &br#""\ud83d""#[..],
            br#""\ude00""#,
            br#""\ud83d\u0041""#,
            br#""\x""#,
            b"\"\xff\"",
            b"\"\xc0\xaf\"",
            b"\"\x01\"",
            br#""\u12""#,
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn compact_output_round_trips() {
        let v = parse(br#" { "a" : [ 1 , "x\u0041" , null , true ] , "b" : { } } "#).unwrap();
        assert_eq!(v.compact(), br#"{"a":[1,"xA",null,true],"b":{}}"#);
        let q = parse(br#""a\"b\u0001""#).unwrap();
        assert_eq!(parse(&q.compact()).unwrap(), q);
    }

    #[test]
    fn message_field_order_is_strict_and_recursive() {
        for raw in [
            &br#"{"b":1,"a":2}"#[..],
            &br#"{"a":{"b":1,"a":2}}"#[..],
            &br#"{"a":[{"b":1,"a":2}]}"#[..],
            &br#"{"a":1,"a":2}"#[..],
        ] {
            assert!(parse_ordered(raw).is_none());
            let mut body = (raw.len() as u32).to_le_bytes().to_vec();
            body.extend_from_slice(raw);
            assert!(abi(&body).is_none());
        }
        let raw = br#"{"a":[{"a":1,"b":2}],"b":null}"#;
        assert_eq!(parse_ordered(raw), parse(raw));
        assert!(parse(br#"{"b":1,"a":2}"#).is_some());
    }

    #[test]
    fn numbers_objects_and_depth_are_strict() {
        for bad in [
            "{\"a\":01}",
            "{\"a\":1.5}",
            "{\"a\":1e3}",
            "{\"a\":-1}",
            "{\"a\":1,}",
            "[1 2]",
            "{\"a\":1,\"a\":2}",
            "{\"a\":18446744073709551616}",
            "[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]",
        ] {
            assert!(parse(bad.as_bytes()).is_none(), "{bad}");
        }
        let v = parse(br#"{"a":1,"b":null}"#).unwrap();
        assert!(
            v.fields(["a", "b"]).is_some()
                && v.fields(["a"]).is_none()
                && v.fields(["a", "c"]).is_none()
        );
        assert_eq!(
            abi(&[2, 0, 0, 0, b'{', b'}']).unwrap(),
            parse(b"{}").unwrap()
        );
        assert!(abi(&[3, 0, 0, 0, b'{', b'}']).is_none());
    }
}
