//! A streaming reader for the JSON-RPC answer of `getblocktemplate`: the
//! answer of a full mainnet block is 2–4 MB of JSON, mostly the hex of the
//! transactions, so it is read in chunks as it arrives and only the fields a
//! block needs are kept, the transaction data decoded to bytes on the fly.
//! A DOM parse would hold the text and its copy at once.
//!
//! Kept: `result.{version, previousblockhash, bits, curtime, height,
//! coinbasevalue, default_witness_commitment}`,
//! `result.transactions[].{txid, data}`, and `error.message`. Everything
//! else is skipped, at any depth.
//!
//! The answer comes from the node, over plain HTTP: what it can make the
//! reader keep is bounded (the nesting, and the transactions to what a block
//! can hold), and memory it cannot have fails the answer, not the firmware.

use super::gbt::{Template, Tx};

/// What went wrong with an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// not JSON as expected
    Syntax(&'static str),
    /// the node answered with an error
    Rpc(String),
    /// a needed field is missing or malformed
    Field(&'static str),
}

/// Where in the document a value or member sits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    /// the top-level object
    Root,
    /// `result` (an object)
    Result,
    /// `result.transactions` (an array)
    Txs,
    /// an element of `result.transactions`
    Tx,
    /// its `depends` (an array)
    Depends,
    /// `error` (an object)
    ErrorObj,
    /// anything else
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
    None,
    Version,
    PrevHash,
    Bits,
    Curtime,
    Height,
    CoinbaseValue,
    Commitment,
    Txid,
    Data,
    Hash,
    Fee,
    DependsSlot,
    /// an element of `depends`
    Depend,
    ErrorMessage,
    /// `result` itself, or `error` when not an object (null = no error)
    ResultSlot,
    ErrorSlot,
    TxsSlot,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// before a value (after `:`, `[` or `,` in an array)
    Value,
    /// in an object, before a key or `}`
    Key,
    /// after a key, before `:`
    Colon,
    /// after a value, before `,` or the closing bracket
    After,
    /// in a key string
    KeyStr { escape: bool },
    /// in a value string
    Str { escape: bool },
    /// in a number or a literal (`true`, `false`, `null`)
    Scalar,
    /// after the top-level value
    Done,
}

struct Frame {
    place: Place,
    /// an object (else an array)
    object: bool,
}

/// The reader: `feed()` the answer in pieces, then `finish()`.
pub struct Parser {
    stack: Vec<Frame>,
    state: State,
    /// the field of the value or key being read
    field: Field,
    /// a key, or a short scalar or string value
    buf: Vec<u8>,
    /// a pending hex digit of `data`
    nibble: Option<u8>,
    /// the `error` member was there and not null
    error: bool,
    error_message: Option<String>,
    tpl: Template,
    have: u8,
    tx: Tx,
    tx_have: u8,
    /// at most this many bytes of transactions (`with_limit()`); None:
    /// all, as the template has them
    limit: Option<usize>,
    /// the fees of all transactions, and of those kept
    fees: u64,
    /// a transaction without a known fee (only allowed without a limit)
    fee_unknown: bool,
    kept_fees: u64,
    kept_bytes: usize,
    /// per transaction of the template: kept
    kept: Vec<bool>,
    /// the wtxids of those kept (internal order)
    wtxids: Vec<[u8; 32]>,
    tx_fee: u64,
    tx_wtxid: [u8; 32],
    /// 1-based indexes of the transactions it depends on
    tx_depends: Vec<u32>,
    /// the bytes of transaction data decoded, kept or not
    tx_data: usize,
}

const HAVE_VERSION: u8 = 1;
const HAVE_PREV: u8 = 2;
const HAVE_BITS: u8 = 4;
const HAVE_TIME: u8 = 8;
const HAVE_HEIGHT: u8 = 16;
const HAVE_VALUE: u8 = 32;
const HAVE_ALL: u8 = 63;
/// a short string or number longer than this is not one we keep
const MAX_SHORT: usize = 256;
/// Containers nested deeper than this make no template (it nests 5 deep: the
/// answer, `result`, `transactions`, a transaction, its `depends`).
const MAX_DEPTH: usize = 32;
/// The transactions' data in all, at most: a block's largest serialized size
/// (`MAX_BLOCK_SERIALIZED_SIZE`), which header and coinbase share.
const MAX_TX_DATA: usize = 4_000_000;
/// Transactions at most: as many as fit in a block at 60 bytes, the smallest
/// a transaction can be (also the most a transaction can depend on).
const MAX_TXS: usize = MAX_TX_DATA / 60;

const TOO_LARGE: Error = Error::Syntax("template too large");
const NO_MEMORY: Error = Error::Syntax("out of memory");

/// `v.push(x)` for a list that grows with the template: at most `MAX_TXS`
/// long, doubled but not past that, and memory that is not there fails the
/// answer.
fn push<T>(v: &mut Vec<T>, x: T) -> Result<(), Error> {
    if v.len() == MAX_TXS {
        return Err(TOO_LARGE);
    }
    if v.len() == v.capacity() {
        let more = v.len().max(16).min(MAX_TXS - v.len());
        v.try_reserve_exact(more).map_err(|_| NO_MEMORY)?;
    }
    v.push(x);
    Ok(())
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn hex_bytes(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks(2)
        .map(|p| Some(hex_digit(p[0])? << 4 | hex_digit(p[1])?))
        .collect()
}

fn hash_internal(s: &[u8]) -> Option<[u8; 32]> {
    let mut h: [u8; 32] = hex_bytes(s)?.try_into().ok()?;
    h.reverse();
    Some(h)
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser {
    pub fn new() -> Self {
        Self {
            stack: Vec::new(),
            state: State::Value,
            field: Field::None,
            buf: Vec::new(),
            nibble: None,
            error: false,
            error_message: None,
            tpl: Template::default(),
            have: 0,
            tx: Tx::default(),
            tx_have: 0,
            limit: None,
            fees: 0,
            fee_unknown: false,
            kept_fees: 0,
            kept_bytes: 0,
            kept: Vec::new(),
            wtxids: Vec::new(),
            tx_fee: 0,
            tx_wtxid: [0; 32],
            tx_depends: Vec::new(),
            tx_data: 0,
        }
    }

    /// A reader for a smaller block: the template's transactions in its
    /// order (the most valuable first), each one that fits into `max_bytes`
    /// with all it depends on; 0: an empty block. `coinbasevalue` becomes
    /// the subsidy (it minus all fees) plus the fees of those kept, the
    /// witness commitment one of them.
    pub fn with_limit(max_bytes: usize) -> Self {
        Self {
            limit: Some(max_bytes),
            ..Self::new()
        }
    }

    /// Room for `n` more bytes of the transaction's data.
    fn data_room(&mut self, n: usize) -> Result<(), Error> {
        if self.tx_data + n > MAX_TX_DATA {
            return Err(TOO_LARGE);
        }
        self.tx_data += n;
        self.tx.data.try_reserve(n).map_err(|_| NO_MEMORY)
    }

    fn place(&self) -> Place {
        self.stack.last().map_or(Place::Root, |f| f.place)
    }

    /// The field of a member `key` in the current object.
    fn member(&self, key: &[u8]) -> Field {
        match (self.place(), key) {
            (Place::Root, b"result") => Field::ResultSlot,
            (Place::Root, b"error") => Field::ErrorSlot,
            (Place::Result, b"version") => Field::Version,
            (Place::Result, b"previousblockhash") => Field::PrevHash,
            (Place::Result, b"bits") => Field::Bits,
            (Place::Result, b"curtime") => Field::Curtime,
            (Place::Result, b"height") => Field::Height,
            (Place::Result, b"coinbasevalue") => Field::CoinbaseValue,
            (Place::Result, b"default_witness_commitment") => Field::Commitment,
            (Place::Result, b"transactions") => Field::TxsSlot,
            (Place::Tx, b"txid") if self.limit != Some(0) => Field::Txid,
            (Place::Tx, b"data") if self.limit != Some(0) => Field::Data,
            (Place::Tx, b"hash") if self.limited() => Field::Hash,
            (Place::Tx, b"fee") => Field::Fee,
            (Place::Tx, b"depends") if self.limited() => Field::DependsSlot,
            (Place::ErrorObj, b"message") => Field::ErrorMessage,
            _ => Field::None,
        }
    }

    /// The place of a container opened as the value of `field`.
    fn container(&self, field: Field, object: bool) -> Place {
        match (field, object, self.place()) {
            (Field::ResultSlot, true, _) => Place::Result,
            (Field::ErrorSlot, true, _) => Place::ErrorObj,
            (Field::TxsSlot, false, _) => Place::Txs,
            (Field::DependsSlot, false, _) => Place::Depends,
            // the elements of `transactions`
            (_, true, Place::Txs) => Place::Tx,
            _ => Place::Other,
        }
    }

    fn open(&mut self, object: bool) -> Result<(), Error> {
        let place = if self.stack.is_empty() {
            if !object {
                return Err(Error::Syntax("not an object"));
            }
            Place::Root
        } else {
            if self.stack.len() >= MAX_DEPTH {
                return Err(Error::Syntax("nested too deep"));
            }
            self.container(self.field, object)
        };
        if place == Place::ErrorObj {
            self.error = true;
        }
        if place == Place::Tx {
            self.tx = Tx::default();
            self.tx_have = 0;
            self.tx_depends.clear();
        }
        self.stack.push(Frame { place, object });
        if place == Place::Depends {
            self.field = Field::Depend;
        }
        self.state = if object { State::Key } else { State::Value };
        Ok(())
    }

    fn close(&mut self, object: bool) -> Result<(), Error> {
        let f = self.stack.pop().ok_or(Error::Syntax("unbalanced"))?;
        if f.object != object {
            return Err(Error::Syntax("mismatched bracket"));
        }
        if f.place == Place::Tx {
            self.transaction()?;
        }
        self.state = if self.stack.is_empty() {
            State::Done
        } else {
            State::After
        };
        Ok(())
    }

    /// Whether a limit above 0 applies (transactions are picked).
    fn limited(&self) -> bool {
        self.limit.is_some_and(|l| l > 0)
    }

    /// The end of a transaction: kept or not.
    fn transaction(&mut self) -> Result<(), Error> {
        let Some(limit) = self.limit else {
            if self.tx_have & 3 != 3 {
                return Err(Error::Field("transaction"));
            }
            match self.fees.checked_add(self.tx_fee) {
                Some(f) if self.tx_have & 4 != 0 => self.fees = f,
                _ => self.fee_unknown = true,
            }
            // the hex was decoded into a growing buffer: give back the rest
            self.tx.data.shrink_to_fit();
            push(&mut self.tpl.transactions, core::mem::take(&mut self.tx))?;
            return Ok(());
        };
        // (BIP 22: a fee may be missing or negative if unknown; then the
        // subsidy is not known either)
        if self.tx_have & 4 == 0 {
            return Err(Error::Field("fee"));
        }
        self.fees = self
            .fees
            .checked_add(self.tx_fee)
            .ok_or(Error::Field("fee"))?;
        if limit == 0 {
            return Ok(());
        }
        if self.tx_have != 15 {
            return Err(Error::Field("transaction"));
        }
        let tx = core::mem::take(&mut self.tx);
        let fits = self.kept_bytes + tx.data.len() <= limit
            && self
                .tx_depends
                .iter()
                .all(|&d| d >= 1 && self.kept.get(d as usize - 1) == Some(&true));
        push(&mut self.kept, fits)?;
        if fits {
            self.kept_bytes += tx.data.len();
            self.kept_fees += self.tx_fee;
            push(&mut self.wtxids, self.tx_wtxid)?;
            let mut tx = tx;
            tx.data.shrink_to_fit();
            push(&mut self.tpl.transactions, tx)?;
        }
        Ok(())
    }

    /// A complete string value.
    fn string(&mut self) -> Result<(), Error> {
        let s = core::mem::take(&mut self.buf);
        match self.field {
            Field::PrevHash => {
                self.tpl.prev_hash = hash_internal(&s).ok_or(Error::Field("previousblockhash"))?;
                self.have |= HAVE_PREV;
            }
            Field::Bits => {
                let b = core::str::from_utf8(&s)
                    .ok()
                    .and_then(|b| u32::from_str_radix(b, 16).ok());
                self.tpl.bits = b.ok_or(Error::Field("bits"))?;
                self.have |= HAVE_BITS;
            }
            Field::Commitment => {
                self.tpl.witness_commitment =
                    Some(hex_bytes(&s).ok_or(Error::Field("default_witness_commitment"))?);
            }
            Field::Txid => {
                self.tx.txid = hash_internal(&s).ok_or(Error::Field("txid"))?;
                self.tx_have |= 1;
            }
            Field::Hash => {
                self.tx_wtxid = hash_internal(&s).ok_or(Error::Field("hash"))?;
                self.tx_have |= 8;
            }
            Field::Data => {
                if self.nibble.take().is_some() {
                    return Err(Error::Field("data"));
                }
                self.tx_have |= 2;
            }
            Field::ErrorMessage => {
                self.error_message = Some(String::from_utf8_lossy(&s).into_owned());
            }
            // `error` as a string
            Field::ErrorSlot => {
                self.error = true;
                self.error_message = Some(String::from_utf8_lossy(&s).into_owned());
            }
            _ => {}
        }
        self.state = State::After;
        Ok(())
    }

    /// A complete number or literal.
    fn scalar(&mut self) -> Result<(), Error> {
        let s = core::mem::take(&mut self.buf);
        let n = || {
            core::str::from_utf8(&s)
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
        };
        match self.field {
            Field::Version => {
                self.tpl.version = n().ok_or(Error::Field("version"))? as u32;
                self.have |= HAVE_VERSION;
            }
            Field::Curtime => {
                self.tpl.curtime = n().ok_or(Error::Field("curtime"))? as u32;
                self.have |= HAVE_TIME;
            }
            Field::Height => {
                self.tpl.height = n().ok_or(Error::Field("height"))? as u32;
                self.have |= HAVE_HEIGHT;
            }
            Field::CoinbaseValue => {
                self.tpl.coinbase_value = n().ok_or(Error::Field("coinbasevalue"))?;
                self.have |= HAVE_VALUE;
            }
            // without a limit an unknown fee (negative) only leaves the fees
            // unknown
            Field::Fee => match n() {
                Some(fee) => {
                    self.tx_fee = fee;
                    self.tx_have |= 4;
                }
                None if self.limit.is_none() => {}
                None => return Err(Error::Field("fee")),
            },
            Field::Depend => {
                let d = n().and_then(|d| u32::try_from(d).ok());
                push(&mut self.tx_depends, d.ok_or(Error::Field("depends"))?)?;
            }
            // `error` as a literal: only `null` is no error
            Field::ErrorSlot if s != b"null" => self.error = true,
            _ => {}
        }
        self.state = State::After;
        Ok(())
    }

    /// Reads the next piece of the answer.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), Error> {
        let mut i = 0;
        while i < chunk.len() {
            // inside a string: up to the next quote or escape at once (the
            // transaction hex is nearly all of the answer)
            if self.state == (State::Str { escape: false }) {
                let rest = &chunk[i..];
                let n = rest
                    .iter()
                    .position(|&c| c == b'"' || c == b'\\')
                    .unwrap_or(rest.len());
                if n > 0 {
                    self.str_run(&rest[..n])?;
                    i += n;
                    continue;
                }
            }
            self.byte(chunk[i])?;
            i += 1;
        }
        Ok(())
    }

    /// Characters of a string value without quote or escape.
    fn str_run(&mut self, mut run: &[u8]) -> Result<(), Error> {
        match self.field {
            Field::Data => {
                let bad = Error::Field("data");
                self.data_room((run.len() + self.nibble.is_some() as usize) / 2)?;
                if let Some(hi) = self.nibble.take() {
                    self.tx
                        .data
                        .push(hi << 4 | hex_digit(run[0]).ok_or(bad.clone())?);
                    run = &run[1..];
                }
                let mut pairs = run.chunks_exact(2);
                for p in &mut pairs {
                    match (hex_digit(p[0]), hex_digit(p[1])) {
                        (Some(h), Some(l)) => self.tx.data.push(h << 4 | l),
                        _ => return Err(bad),
                    }
                }
                if let [c] = pairs.remainder() {
                    self.nibble = Some(hex_digit(*c).ok_or(bad)?);
                }
                Ok(())
            }
            // a string nobody needs: not kept
            Field::None => Ok(()),
            _ => run.iter().try_for_each(|&c| self.push_short(c)),
        }
    }

    fn byte(&mut self, c: u8) -> Result<(), Error> {
        match self.state {
            State::Str { escape } => {
                if escape {
                    self.state = State::Str { escape: false };
                    // hex and the fields kept never need an escape; keep the
                    // escaped character as it is
                    return self.push_str(c);
                }
                match c {
                    b'\\' => self.state = State::Str { escape: true },
                    b'"' => self.string()?,
                    _ => self.push_str(c)?,
                }
                Ok(())
            }
            State::KeyStr { escape } => {
                if escape {
                    self.state = State::KeyStr { escape: false };
                    return self.push_short(c);
                }
                match c {
                    b'\\' => self.state = State::KeyStr { escape: true },
                    b'"' => {
                        let key = core::mem::take(&mut self.buf);
                        self.field = self.member(&key);
                        self.state = State::Colon;
                    }
                    _ => self.push_short(c)?,
                }
                Ok(())
            }
            State::Scalar => {
                if matches!(c, b',' | b'}' | b']') || c.is_ascii_whitespace() {
                    self.scalar()?;
                    return self.byte(c);
                }
                self.push_short(c)
            }
            _ if c.is_ascii_whitespace() => Ok(()),
            State::Value => match c {
                b'{' => self.open(true),
                b'[' => self.open(false),
                b']' if self.stack.last().is_some_and(|f| !f.object) => self.close(false),
                b'"' => {
                    self.buf.clear();
                    self.state = State::Str { escape: false };
                    Ok(())
                }
                b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => {
                    self.buf.clear();
                    self.buf.push(c);
                    self.state = State::Scalar;
                    Ok(())
                }
                _ => Err(Error::Syntax("value expected")),
            },
            State::Key => match c {
                b'"' => {
                    self.buf.clear();
                    self.state = State::KeyStr { escape: false };
                    Ok(())
                }
                b'}' => self.close(true),
                _ => Err(Error::Syntax("key expected")),
            },
            State::Colon => match c {
                b':' => {
                    self.state = State::Value;
                    Ok(())
                }
                _ => Err(Error::Syntax("':' expected")),
            },
            State::After => match c {
                b',' => {
                    let object = self.stack.last().is_some_and(|f| f.object);
                    self.field = if self.place() == Place::Depends {
                        Field::Depend
                    } else {
                        Field::None
                    };
                    self.state = if object { State::Key } else { State::Value };
                    Ok(())
                }
                b'}' => self.close(true),
                b']' => self.close(false),
                _ => Err(Error::Syntax("',' expected")),
            },
            State::Done => Err(Error::Syntax("data after the answer")),
        }
    }

    /// A character of a string value: the transaction data is decoded at
    /// once, other values we keep are short.
    fn push_str(&mut self, c: u8) -> Result<(), Error> {
        if self.field == Field::Data {
            let d = hex_digit(c).ok_or(Error::Field("data"))?;
            match self.nibble.take() {
                Some(hi) => {
                    self.data_room(1)?;
                    self.tx.data.push(hi << 4 | d)
                }
                None => self.nibble = Some(d),
            }
            return Ok(());
        }
        if self.field == Field::None {
            // a string nobody needs (e.g. a long `coinbaseaux` or a txid of
            // `depends`): not kept
            return Ok(());
        }
        self.push_short(c)
    }

    fn push_short(&mut self, c: u8) -> Result<(), Error> {
        if self.buf.len() >= MAX_SHORT {
            return Err(Error::Syntax("value too long"));
        }
        self.buf.push(c);
        Ok(())
    }

    /// The template, once the whole answer was read.
    pub fn finish(mut self) -> Result<Template, Error> {
        if self.state == State::Scalar && self.stack.is_empty() {
            self.scalar()?;
        }
        if self.state != State::Done {
            return Err(Error::Syntax("incomplete answer"));
        }
        if self.error {
            return Err(Error::Rpc(
                self.error_message.unwrap_or_else(|| "error".into()),
            ));
        }
        if self.have != HAVE_ALL {
            return Err(Error::Field("template"));
        }
        if self.limit.is_none() {
            self.tpl.fees = (!self.fee_unknown).then_some(self.fees);
        } else {
            self.tpl.fees = Some(self.kept_fees);
            let subsidy = self.tpl.coinbase_value.checked_sub(self.fees);
            self.tpl.coinbase_value = subsidy
                .and_then(|s| s.checked_add(self.kept_fees))
                .ok_or(Error::Field("coinbasevalue"))?;
            self.tpl.witness_commitment = if self.tpl.transactions.is_empty() {
                None
            } else {
                Some(super::gbt::witness_commitment(&self.wtxids))
            };
        }
        Ok(self.tpl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::ajson;

    /// A template with nested members the reader has to skip.
    const ANSWER: &str = r#"{"result":{"capabilities":["proposal"],"version":536870912,"rules":["csv","!segwit","taproot"],"vbavailable":{},"vbrequired":0,"previousblockhash":"0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206","transactions":[{"data":"0200000001aa","txid":"1111111111111111111111111111111111111111111111111111111111111111","hash":"2222222222222222222222222222222222222222222222222222222222222222","depends":[],"fee":1000,"sigops":4,"weight":561},{"data":"02000000","txid":"3333333333333333333333333333333333333333333333333333333333333333","hash":"4444444444444444444444444444444444444444444444444444444444444444","depends":[1],"fee":-5,"sigops":1,"weight":400}],"coinbaseaux":{"flags":""},"coinbasevalue":5000002302,"longpollid":"0f91x","target":"7fffff0000000000000000000000000000000000000000000000000000000000","mintime":1296688603,"mutable":["time","transactions","prevblock"],"noncerange":"00000000ffffffff","sigoplimit":80000,"sizelimit":4000000,"weightlimit":4000000,"curtime":1733150000,"bits":"207fffff","height":137,"default_witness_commitment":"6a24aa21a9ed0000000000000000000000000000000000000000000000000000000000000000"},"error":null,"id":1}"#;

    fn parse_in(text: &[u8], chunk: usize) -> Result<Template, Error> {
        let mut p = Parser::new();
        for c in text.chunks(chunk) {
            p.feed(c)?;
        }
        p.finish()
    }

    #[test]
    fn same_as_the_dom_parse_in_any_chunking() {
        let doc = ajson::deserialize(ANSWER.as_bytes()).unwrap();
        let want = Template::from_json(doc.get("result")).unwrap();
        for chunk in [1, 2, 3, 7, 64, 1000, ANSWER.len()] {
            assert_eq!(
                parse_in(ANSWER.as_bytes(), chunk),
                Ok(want.clone()),
                "chunk {chunk}"
            );
        }
        assert_eq!(want.transactions.len(), 2);
        assert_eq!(want.transactions[0].data, [2, 0, 0, 0, 1, 0xaa]);
        assert_eq!(want.coinbase_value, 5_000_002_302);
        // a fee of -5: unknown
        assert_eq!(want.fees, None);
        let known = ANSWER.replace("\"fee\":-5", "\"fee\":1302");
        assert_eq!(parse_in(known.as_bytes(), 7).unwrap().fees, Some(2302));
    }

    #[test]
    fn rpc_errors_and_broken_answers() {
        let e = r#"{"result":null,"error":{"code":-9,"message":"Bitcoin Core is in initial sync and waiting for blocks..."},"id":1}"#;
        assert_eq!(
            parse_in(e.as_bytes(), 5),
            Err(Error::Rpc(
                "Bitcoin Core is in initial sync and waiting for blocks...".into()
            ))
        );
        assert!(matches!(
            parse_in(&ANSWER.as_bytes()[..500], 64),
            Err(Error::Syntax(_))
        ));
        let bad_hex = ANSWER.replace("0200000001aa", "0200000001ax");
        assert_eq!(parse_in(bad_hex.as_bytes(), 9), Err(Error::Field("data")));
        let no_height = ANSWER.replace("\"height\":137,", "");
        assert_eq!(
            parse_in(no_height.as_bytes(), 9),
            Err(Error::Field("template"))
        );
    }

    #[test]
    fn without_transactions_the_subsidy_is_left() {
        let parse = |text: &str, chunk: usize| {
            let mut p = Parser::with_limit(0);
            for c in text.as_bytes().chunks(chunk) {
                p.feed(c)?;
            }
            p.finish()
        };
        let answer = ANSWER.replace("\"fee\":-5", "\"fee\":1302");
        let full = parse_in(answer.as_bytes(), 64).unwrap();
        for chunk in [1, 7, 64, answer.len()] {
            let t = parse(&answer, chunk).unwrap();
            assert!(t.transactions.is_empty());
            assert_eq!(t.witness_commitment, None);
            assert_eq!(t.coinbase_value, 5_000_000_000, "chunk {chunk}");
            assert_eq!(t.fees, Some(0));
            let rest = Template {
                coinbase_value: full.coinbase_value,
                fees: full.fees,
                witness_commitment: full.witness_commitment.clone(),
                transactions: full.transactions.clone(),
                ..t
            };
            assert_eq!(rest, full);
        }
        // an unknown fee: the subsidy is not known
        assert_eq!(parse(ANSWER, 64), Err(Error::Field("fee")));
        let no_fee = answer.replace("\"fee\":1302,", "");
        assert_eq!(parse(&no_fee, 64), Err(Error::Field("fee")));
        // fees above the coinbase value
        let too_much = answer.replace("\"fee\":1302", "\"fee\":5000001303");
        assert_eq!(parse(&too_much, 64), Err(Error::Field("coinbasevalue")));
    }

    /// Three transactions of 12, 10 and 3 bytes (fees 100, 50, 7); the
    /// second depends on the first.
    fn three_txs() -> String {
        let tx = |n: u8, len: usize, fee: u64, depends: &str| {
            format!(
                r#"{{"data":"{}","txid":"{}","hash":"{}","depends":[{depends}],"fee":{fee},"sigops":1,"weight":40}}"#,
                format!("{n:02x}").repeat(len),
                format!("{n:02x}").repeat(32),
                format!("{:02x}", n + 0x10).repeat(32),
            )
        };
        format!(
            r#"{{"result":{{"version":536870912,"previousblockhash":"{}","transactions":[{},{},{}],"coinbasevalue":5000000157,"curtime":1733150000,"bits":"207fffff","height":137,"default_witness_commitment":"6a24aa21a9ed{}"}},"error":null,"id":1}}"#,
            "00".repeat(32),
            tx(1, 12, 100, ""),
            tx(2, 10, 50, "1"),
            tx(3, 3, 7, ""),
            "00".repeat(32)
        )
    }

    #[test]
    fn with_a_limit_the_transactions_that_fit() {
        let answer = three_txs();
        let parse = |limit: usize, chunk: usize| {
            let mut p = Parser::with_limit(limit);
            for c in answer.as_bytes().chunks(chunk) {
                p.feed(c).unwrap();
            }
            p.finish().unwrap()
        };
        let full = parse_in(answer.as_bytes(), 64).unwrap();
        // (limit, transactions kept, their fees)
        for (limit, kept, fees) in [
            (0, &[][..], 0),
            // the first does not fit, the second depends on it
            (11, &[3][..], 7),
            (12, &[1][..], 100),
            (15, &[1, 3][..], 107),
            (22, &[1, 2][..], 150),
            (25, &[1, 2, 3][..], 157),
            (1_000_000, &[1, 2, 3][..], 157),
        ] {
            for chunk in [1, 5, 64, answer.len()] {
                let t = parse(limit, chunk);
                let ids: Vec<u8> = t.transactions.iter().map(|t| t.txid[0]).collect();
                assert_eq!(ids, kept, "limit {limit} chunk {chunk}");
                assert_eq!(t.coinbase_value, 5_000_000_000 + fees, "limit {limit}");
                assert_eq!(t.fees, Some(fees), "limit {limit}");
                let wtxids: Vec<[u8; 32]> = kept.iter().map(|&n| [n + 0x10; 32]).collect();
                let commitment =
                    (!kept.is_empty()).then(|| super::super::gbt::witness_commitment(&wtxids));
                assert_eq!(t.witness_commitment, commitment, "limit {limit}");
                let data: Vec<_> = t.transactions.iter().map(|t| t.data.clone()).collect();
                let want: Vec<_> = full
                    .transactions
                    .iter()
                    .filter(|t| kept.contains(&t.txid[0]))
                    .map(|t| t.data.clone())
                    .collect();
                assert_eq!(data, want);
            }
        }
        // a dependency on a transaction not in the template is not kept
        let bad = answer.replace(r#""depends":[1]"#, r#""depends":[7,1]"#);
        let mut p = Parser::with_limit(1_000_000);
        p.feed(bad.as_bytes()).unwrap();
        let t = p.finish().unwrap();
        assert_eq!(t.transactions.len(), 2);
        // a missing wtxid
        let no_hash = answer.replacen(r#""hash""#, r#""hush""#, 1);
        let mut p = Parser::with_limit(100);
        assert_eq!(p.feed(no_hash.as_bytes()), Err(Error::Field("transaction")));
    }

    /// The answer with `txs` in place of its transactions.
    fn with_txs(txs: &str) -> String {
        let (head, rest) = ANSWER.split_once(r#""transactions":["#).unwrap();
        let (_, tail) = rest.split_once(r#"}],"coinbaseaux""#).unwrap();
        format!(r#"{head}"transactions":[{txs}],"coinbaseaux"{tail}"#)
    }

    fn tx(data_hex: &str, depends: &str) -> String {
        format!(
            r#"{{"data":"{data_hex}","txid":"{}","hash":"{}","depends":[{depends}],"fee":0}}"#,
            "11".repeat(32),
            "22".repeat(32)
        )
    }

    fn parse_limited(text: &[u8], limit: usize, chunk: usize) -> Result<Template, Error> {
        let mut p = Parser::with_limit(limit);
        for c in text.chunks(chunk) {
            p.feed(c)?;
        }
        p.finish()
    }

    #[test]
    fn what_the_node_can_make_it_keep_is_bounded() {
        // nesting, in a member that is skipped
        let deep = |n| {
            ANSWER.replace(
                r#""vbavailable":{}"#,
                &format!(r#""vbavailable":{}{}"#, "[".repeat(n), "]".repeat(n)),
            )
        };
        assert!(parse_in(deep(MAX_DEPTH - 2).as_bytes(), 1000).is_ok());
        assert_eq!(
            parse_in(deep(MAX_DEPTH - 1).as_bytes(), 1000),
            Err(Error::Syntax("nested too deep"))
        );
        assert_eq!(
            parse_in(deep(100_000).as_bytes(), 1000),
            Err(Error::Syntax("nested too deep"))
        );

        // the data of a full block, in two transactions, in odd chunks (a
        // byte split across them)
        let half = "ab".repeat(MAX_TX_DATA / 2);
        let full = with_txs(&format!("{},{}", tx(&half, ""), tx(&half, "")));
        let t = parse_in(full.as_bytes(), 4097).unwrap();
        let kept: usize = t.transactions.iter().map(|t| t.data.len()).sum();
        assert_eq!(kept, MAX_TX_DATA);
        // with a limit nothing of it is kept, but it is still read
        let t = parse_limited(full.as_bytes(), 1000, 4097).unwrap();
        assert!(t.transactions.is_empty());
        // a byte more
        let more = format!("{},{},{}", tx(&half, ""), tx(&half, ""), tx("00", ""));
        let more = with_txs(&more);
        assert_eq!(parse_in(more.as_bytes(), 4097), Err(TOO_LARGE));
        assert_eq!(parse_in(more.as_bytes(), 1), Err(TOO_LARGE));
        assert_eq!(parse_limited(more.as_bytes(), 1000, 4097), Err(TOO_LARGE));
        // one transaction larger than a block, read before the limit drops it
        let huge = with_txs(&tx(&"ab".repeat(MAX_TX_DATA + 1), ""));
        assert_eq!(parse_limited(huge.as_bytes(), 1000, 4097), Err(TOO_LARGE));

        // a flood of tiny transactions
        let one = tx("00", "");
        let txs = |n| vec![one.as_str(); n].join(",");
        let t = parse_in(with_txs(&txs(MAX_TXS)).as_bytes(), 65536).unwrap();
        assert_eq!(t.transactions.len(), MAX_TXS);
        assert!(t.transactions.capacity() <= MAX_TXS);
        let flood = with_txs(&txs(MAX_TXS + 1));
        assert_eq!(parse_in(flood.as_bytes(), 65536), Err(TOO_LARGE));
        // with a limit the first 1000 (a byte each) are kept, but every
        // one counts
        let t = parse_limited(with_txs(&txs(MAX_TXS)).as_bytes(), 1000, 65536).unwrap();
        assert_eq!(t.transactions.len(), 1000);
        assert_eq!(parse_limited(flood.as_bytes(), 1000, 65536), Err(TOO_LARGE));

        // a transaction that depends on more than a block can hold
        let ones = |n| vec!["1"; n].join(",");
        let first = tx("00", "");
        let depends = |n| with_txs(&format!("{first},{}", tx("00", &ones(n))));
        let t = parse_limited(depends(MAX_TXS).as_bytes(), 1000, 4096).unwrap();
        assert_eq!(t.transactions.len(), 2);
        assert_eq!(
            parse_limited(depends(MAX_TXS + 1).as_bytes(), 1000, 4096),
            Err(TOO_LARGE)
        );
    }
}
