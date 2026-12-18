use super::*;

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(count).ok_or(BAD_ARGS)?;
        let bytes = self.bytes.get(self.offset..end).ok_or(BAD_ARGS)?;
        self.offset = end;
        Ok(bytes)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| BAD_ARGS)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.array()?))
    }
    pub fn end(&self) -> Result<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(BAD_ARGS)
        }
    }
    pub fn address(&mut self) -> Result<AccountAddress> {
        Ok(AccountAddress {
            dapp_id: self.array()?,
            account_id: self.array()?,
        })
    }
}

pub(crate) fn owners(r: &mut Reader<'_>) -> Result<Vec<Owner>> {
    let count = usize::from(r.u8()?);
    if !(1..=32).contains(&count) {
        return Err(BAD_ARGS);
    }
    let mut values = vec![];
    for _ in 0..count {
        values.push(r.address()?);
    }
    Ok(values)
}
pub(crate) fn transfer(r: &mut Reader<'_>) -> Result<Transfer> {
    let destination = r.address()?;
    if destination.account_id == [0; 32] {
        return Err(1125);
    }
    let fuel = r.u128()?;
    let method = r.u64()?;
    let count = usize::from(r.u8()?);
    if count > 16 {
        return Err(BAD_ARGS);
    }
    let mut extra = vec![];
    let mut last = None;
    for _ in 0..count {
        let currency_id = r.u32()?;
        let amount = r.u128()?;
        if amount == 0 || last.is_some_and(|v| v >= currency_id) {
            return Err(BAD_ARGS);
        }
        last = Some(currency_id);
        extra.push(CurrencyAmount {
            currency_id,
            amount,
        });
    }
    let len = r.u32()? as usize;
    if len > MAX_BODY {
        return Err(BAD_ARGS);
    }
    let body = r.take(len)?.to_vec();
    Ok(Transfer {
        destination,
        fuel,
        extra,
        method,
        body,
    })
}

pub(crate) trait Encode {
    fn encode(&self) -> Vec<u8>;
}
pub(crate) trait Decode: Sized {
    fn decode(bytes: &[u8]) -> Result<Self>;
}
fn put_owners(out: &mut Vec<u8>, owners: &[Owner]) {
    out.push(owners.len() as u8);
    for owner in owners {
        out.extend(owner.dapp_id);
        out.extend(owner.account_id);
    }
}
fn put_transfer(out: &mut Vec<u8>, t: &Transfer) {
    out.extend(t.destination.dapp_id);
    out.extend(t.destination.account_id);
    out.extend(t.fuel.to_le_bytes());
    out.extend(t.method.to_le_bytes());
    out.push(t.extra.len() as u8);
    for a in &t.extra {
        out.extend(a.currency_id.to_le_bytes());
        out.extend(a.amount.to_le_bytes());
    }
    out.extend((t.body.len() as u32).to_le_bytes());
    out.extend(&t.body);
}
impl Encode for Wallet {
    fn encode(&self) -> Vec<u8> {
        let mut out = b"EMAV\x02".to_vec();
        put_owners(&mut out, &self.owners);
        out.extend([self.payments, self.administration]);
        out.extend(self.nonce.to_le_bytes());
        out.extend(self.next_id.to_le_bytes());
        out.push(self.requests.len() as u8);
        for q in &self.requests {
            out.extend(q.id.to_le_bytes());
            out.extend(q.expires.to_le_bytes());
            out.push(q.creator);
            out.extend(q.mask.to_le_bytes());
            match &q.action {
                Action::Transfers { nonce, items } => {
                    out.push(0);
                    out.extend(nonce.to_le_bytes());
                    out.push(items.len() as u8);
                    for t in items {
                        put_transfer(&mut out, t);
                    }
                }
                Action::Owners {
                    owners,
                    payments,
                    administration,
                } => {
                    out.push(1);
                    put_owners(&mut out, owners);
                    out.extend([*payments, *administration]);
                }
            }
        }
        let mut framed = (out.len() as u32).to_le_bytes().to_vec();
        framed.extend(out);
        framed
    }
}
impl Decode for Wallet {
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut frame = Reader::new(bytes);
        let len = frame.u32()? as usize;
        let raw = frame.take(len)?;
        frame.end()?;
        let mut r = Reader::new(raw);
        if r.take(5)? != b"EMAV\x02" {
            return Err(BAD_STATE);
        }
        let owners = owners(&mut r)?;
        let payments = r.u8()?;
        let administration = r.u8()?;
        validate_owners(&owners, payments, administration)?;
        let nonce = r.u64()?;
        let next_id = r.u64()?;
        if next_id == 0 {
            return Err(BAD_STATE);
        }
        let count = usize::from(r.u8()?);
        if count > MAX_REQUESTS {
            return Err(BAD_STATE);
        }
        let mut requests: Vec<Request> = vec![];
        for _ in 0..count {
            let id = r.u64()?;
            let expires = r.u32()?;
            let creator = r.u8()?;
            let mask = r.u32()?;
            if id == 0
                || id >= next_id
                || requests.last().is_some_and(|q| q.id >= id)
                || usize::from(creator) >= owners.len()
                || (u64::from(mask) >> owners.len()) != 0
                || mask & (1u32 << creator) == 0
                || requests.iter().filter(|q| q.creator == creator).count() >= 5
            {
                return Err(BAD_STATE);
            }
            let action = match r.u8()? {
                0 => {
                    let n = r.u64()?;
                    let len = usize::from(r.u8()?);
                    if n <= nonce || !(1..=5).contains(&len) {
                        return Err(BAD_STATE);
                    }
                    let mut items = vec![];
                    for _ in 0..len {
                        items.push(transfer(&mut r)?);
                    }
                    Action::Transfers { nonce: n, items }
                }
                1 => {
                    let values = self::owners(&mut r)?;
                    let p = r.u8()?;
                    let a = r.u8()?;
                    validate_owners(&values, p, a)?;
                    Action::Owners {
                        owners: values,
                        payments: p,
                        administration: a,
                    }
                }
                _ => return Err(BAD_STATE),
            };
            let threshold = match action {
                Action::Transfers { .. } => payments,
                Action::Owners { .. } => administration,
            };
            if mask.count_ones() >= u32::from(threshold) {
                return Err(BAD_STATE);
            }
            requests.push(Request {
                id,
                expires,
                creator,
                mask,
                action,
            });
        }
        r.end()?;
        Ok(Wallet {
            owners,
            payments,
            administration,
            nonce,
            next_id,
            requests,
        })
    }
}
