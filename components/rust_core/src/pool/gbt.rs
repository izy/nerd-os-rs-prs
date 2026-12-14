//! Solo mining against a Bitcoin Core node with `getblocktemplate`
//! (BIP 22/23), without a pool: the template becomes the parts of a Stratum
//! `mining.notify` (coinbase split around the extranonces, merkle branches),
//! so the job pipeline stays the same, and a solved header becomes the block
//! for `submitblock`.
//!
//! Byte orders: GBT gives hashes (`previousblockhash`, `txid`) in the
//! reversed display order; inside this module and in the header they are in
//! the internal order (as hashed).

use crate::mining::sha256d;
use crate::util::ajson::Json;

/// The output script for a payout address: SegWit v0/v1 for mainnet
/// (`bc1`), testnet/signet (`tb1`) and regtest (`bcrt1`), P2PKH and P2SH
/// for mainnet and testnet. The Base58Check checksum is verified (a typo
/// must not send a block reward to a script nobody owns).
pub fn payout_script(addr: &str) -> Option<Vec<u8>> {
    if let Ok((hrp, version, program)) = bech32::segwit::decode(addr) {
        if ![bech32::hrp::BC, bech32::hrp::TB, bech32::hrp::BCRT].contains(&hrp) {
            return None;
        }
        let v = version.to_u8();
        let op = match v {
            0 => 0x00,
            1..=16 => 0x50 + v,
            _ => return None,
        };
        if !(2..=40).contains(&program.len()) || (v == 0 && ![20, 32].contains(&program.len())) {
            return None;
        }
        return Some([&[op, program.len() as u8][..], &program].concat());
    }
    let raw = bs58::decode(addr)
        .into_vec()
        .ok()
        .filter(|r| r.len() == 25)?;
    let check = sha256d(&raw[..21]);
    if raw[21..] != check[..4] {
        return None;
    }
    let hash160 = &raw[1..21];
    match raw[0] {
        // P2PKH
        0x00 | 0x6f => Some([&[0x76, 0xa9, 0x14][..], hash160, &[0x88, 0xac]].concat()),
        // P2SH
        0x05 | 0xc4 => Some([&[0xa9, 0x14][..], hash160, &[0x87]].concat()),
        _ => None,
    }
}

/// Whether `addr` is an address of a test network: SegWit for testnet or
/// signet (`tb1`) or regtest (`bcrt1`), or Base58Check (checksum verified)
/// P2PKH or P2SH of the test networks (`m`/`n`, `2`).
pub fn is_test_network(addr: &str) -> bool {
    if let Ok((hrp, ..)) = bech32::segwit::decode(addr) {
        return [bech32::hrp::TB, bech32::hrp::BCRT].contains(&hrp);
    }
    bs58::decode(addr)
        .into_vec()
        .ok()
        .filter(|r| r.len() == 25 && r[21..] == sha256d(&r[..21])[..4])
        .is_some_and(|r| matches!(r[0], 0x6f | 0xc4))
}

/// The parts of a template that a block is built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Template {
    pub version: u32,
    /// internal byte order
    pub prev_hash: [u8; 32],
    pub bits: u32,
    pub curtime: u32,
    pub height: u32,
    /// subsidy plus fees (sat)
    pub coinbase_value: u64,
    /// the fees of `transactions` (sat), if the node knows them all
    pub fees: Option<u64>,
    /// the output script of the witness commitment (BIP 141), if any
    pub witness_commitment: Option<Vec<u8>>,
    pub transactions: Vec<Tx>,
}

/// A template transaction: its txid (internal order) for the merkle tree and
/// its serialization (with witness) for the block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tx {
    pub txid: [u8; 32],
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// a field is missing or has the wrong type or length
    Field(&'static str),
    /// the coinbase scriptSig would exceed 100 bytes (consensus)
    ScriptSigTooLong,
}

fn hex(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    s.chunks(2)
        .map(|p| u8::from_str_radix(core::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// A 32-byte hash in display order (hex) as internal bytes.
fn hash_internal(s: &[u8]) -> Option<[u8; 32]> {
    let mut h: [u8; 32] = hex(s)?.try_into().ok()?;
    h.reverse();
    Some(h)
}

impl Template {
    /// The `result` of `getblocktemplate`.
    pub fn from_json(r: &Json) -> Result<Self, Error> {
        let str_field = |k: &'static str| r.get(k).as_cstr().ok_or(Error::Field(k));
        let prev_hash = hash_internal(str_field("previousblockhash")?)
            .ok_or(Error::Field("previousblockhash"))?;
        let bits = core::str::from_utf8(str_field("bits")?)
            .ok()
            .and_then(|b| u32::from_str_radix(b, 16).ok())
            .ok_or(Error::Field("bits"))?;
        let witness_commitment = match r.get("default_witness_commitment").as_cstr() {
            Some(c) => Some(hex(c).ok_or(Error::Field("default_witness_commitment"))?),
            None => None,
        };
        let txs = r.get("transactions");
        let mut transactions = Vec::with_capacity(txs.len());
        let mut fees = Some(0u64);
        for i in 0..txs.len() {
            let t = txs.at(i);
            let txid = t
                .get("txid")
                .as_cstr()
                .and_then(hash_internal)
                .ok_or(Error::Field("txid"))?;
            let data = t
                .get("data")
                .as_cstr()
                .and_then(hex)
                .ok_or(Error::Field("data"))?;
            // (BIP 22: missing or negative if unknown)
            let fee = t.get("fee").as_uint(u64::MAX);
            fees = fees.zip(fee).and_then(|(a, b)| a.checked_add(b));
            transactions.push(Tx { txid, data });
        }
        Ok(Self {
            version: r.get("version").to_u32(),
            prev_hash,
            bits,
            curtime: r.get("curtime").to_u32(),
            height: r.get("height").to_u32(),
            coinbase_value: r.get("coinbasevalue").to_u64(),
            fees,
            witness_commitment,
            transactions,
        })
    }
}

/// The block height as the first push of the coinbase scriptSig (BIP 34),
/// serialized as Bitcoin Core's `CScript() << height` does: `OP_0`, `OP_1` …
/// `OP_16` for 0..=16, else a minimal little-endian number push (with a sign
/// byte if the top bit is set).
pub fn height_push(height: u32) -> Vec<u8> {
    match height {
        0 => vec![0x00],
        1..=16 => vec![0x50 + height as u8],
        _ => {
            let mut n = height.to_le_bytes().to_vec();
            while n.last() == Some(&0) {
                n.pop();
            }
            if n.last().is_some_and(|b| b & 0x80 != 0) {
                n.push(0);
            }
            let mut out = vec![n.len() as u8];
            out.extend(n);
            out
        }
    }
}

fn varint(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend((n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend((n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend(n.to_le_bytes());
        }
    }
}

/// The coinbase split around the extranonces, as in `mining.notify`:
/// `prefix | extranonce | suffix` is the transaction without witness (for the
/// txid and the merkle root).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coinbase {
    pub prefix: Vec<u8>,
    pub suffix: Vec<u8>,
    pub extranonce_len: usize,
}

const SEQUENCE: [u8; 4] = [0xff; 4];

impl Coinbase {
    /// The coinbase of `t` paying everything to `payout_script`, with `tag`
    /// after the height and room for `extranonce_len` bytes at the end of the
    /// scriptSig.
    pub fn new(
        t: &Template,
        payout_script: &[u8],
        tag: &[u8],
        extranonce_len: usize,
    ) -> Result<Self, Error> {
        let mut script_sig = height_push(t.height);
        if !tag.is_empty() {
            // a push, so the tag stays data in any client's view
            script_sig.push(tag.len() as u8);
            script_sig.extend(tag);
        }
        let script_sig_len = script_sig.len() + extranonce_len;
        if script_sig_len > 100 || tag.len() > 75 {
            return Err(Error::ScriptSigTooLong);
        }

        let mut prefix = Vec::new();
        prefix.extend(1u32.to_le_bytes()); // version
        prefix.push(1); // one input: the null prevout
        prefix.extend([0u8; 32]);
        prefix.extend([0xff; 4]);
        varint(script_sig_len as u64, &mut prefix);
        prefix.extend(&script_sig);

        let mut suffix = SEQUENCE.to_vec();
        let outputs = 1 + usize::from(t.witness_commitment.is_some());
        varint(outputs as u64, &mut suffix);
        suffix.extend(t.coinbase_value.to_le_bytes());
        varint(payout_script.len() as u64, &mut suffix);
        suffix.extend(payout_script);
        if let Some(c) = &t.witness_commitment {
            suffix.extend(0u64.to_le_bytes());
            varint(c.len() as u64, &mut suffix);
            suffix.extend(c);
        }
        suffix.extend(0u32.to_le_bytes()); // locktime
        Ok(Self {
            prefix,
            suffix,
            extranonce_len,
        })
    }

    /// The transaction without witness for `extranonce`.
    pub fn tx(&self, extranonce: &[u8]) -> Vec<u8> {
        debug_assert_eq!(extranonce.len(), self.extranonce_len);
        [&self.prefix[..], extranonce, &self.suffix].concat()
    }

    /// The transaction with the witness reserved value (32 zero bytes, BIP
    /// 141) as it goes into a block with a witness commitment.
    pub fn tx_with_witness(&self, extranonce: &[u8]) -> Vec<u8> {
        let tx = self.tx(extranonce);
        let (head, rest) = tx.split_at(4);
        let (body, locktime) = rest.split_at(rest.len() - 4);
        let mut out = head.to_vec();
        out.extend([0x00, 0x01]); // marker, flag
        out.extend(body);
        out.extend([0x01, 0x20]); // one witness item of 32 bytes
        out.extend([0u8; 32]);
        out.extend(locktime);
        out
    }
}

/// The merkle branches of the coinbase (position 0) over `txids`, in the
/// order `mining.notify` gives them.
pub fn merkle_branches(txids: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut branches = Vec::new();
    // the coinbase's slot is None, the rest are the hashes of a level
    let mut level: Vec<[u8; 32]> = txids.to_vec();
    while !level.is_empty() {
        branches.push(level[0]);
        // pair the rest after the sibling; an odd count repeats the last
        let rest = &level[1..];
        let mut next = Vec::with_capacity(rest.len().div_ceil(2));
        for pair in rest.chunks(2) {
            let b = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(sha256d(&[pair[0], b].concat()));
        }
        level = next;
    }
    branches
}

/// The witness commitment output script (BIP 141) of a block with these
/// transactions (`wtxids` in internal order, without the coinbase, whose
/// wtxid counts as zero) and the witness reserved value of zeros.
pub fn witness_commitment(wtxids: &[[u8; 32]]) -> Vec<u8> {
    let mut level: Vec<[u8; 32]> = core::iter::once([0u8; 32])
        .chain(wtxids.iter().copied())
        .collect();
    while level.len() > 1 {
        // an odd count repeats the last
        level = level
            .chunks(2)
            .map(|p| sha256d(&[p[0], p[p.len() - 1]].concat()))
            .collect();
    }
    let commitment = sha256d(&[level[0], [0u8; 32]].concat());
    [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &commitment].concat()
}

/// The 80-byte header.
pub fn header(t: &Template, merkle_root: &[u8; 32], ntime: u32, nonce: u32) -> [u8; 80] {
    let mut h = [0u8; 80];
    h[0..4].copy_from_slice(&t.version.to_le_bytes());
    h[4..36].copy_from_slice(&t.prev_hash);
    h[36..68].copy_from_slice(merkle_root);
    h[68..72].copy_from_slice(&ntime.to_le_bytes());
    h[72..76].copy_from_slice(&t.bits.to_le_bytes());
    h[76..80].copy_from_slice(&nonce.to_le_bytes());
    h
}

/// The block for `submitblock` in pieces: the header, the transaction
/// count and the coinbase (with witness when the template commits to one),
/// then the template's transactions as they are (not copied: a mainnet
/// block is 1–2 MB).
pub struct Block<'a> {
    pub head: Vec<u8>,
    pub transactions: &'a [Tx],
}

impl<'a> Block<'a> {
    pub fn new(t: &'a Template, header: &[u8; 80], coinbase: &Coinbase, extranonce: &[u8]) -> Self {
        let mut head = header.to_vec();
        varint(1 + t.transactions.len() as u64, &mut head);
        if t.witness_commitment.is_some() {
            head.extend(coinbase.tx_with_witness(extranonce));
        } else {
            head.extend(coinbase.tx(extranonce));
        }
        Self {
            head,
            transactions: &t.transactions,
        }
    }

    pub fn parts(&self) -> impl Iterator<Item = &[u8]> {
        core::iter::once(&self.head[..]).chain(self.transactions.iter().map(|t| &t.data[..]))
    }

    pub fn to_vec(&self) -> Vec<u8> {
        self.parts().collect::<Vec<_>>().concat()
    }
}

/// The bytes of extranonce1 plus extranonce2 for a share: `extranonce1`
/// as given to the job, `extranonce2` as the share's hex.
fn extranonce(extranonce1: &[u8], extranonce2_hex: &[u8]) -> Option<Vec<u8>> {
    if extranonce2_hex.len() % 2 != 0 {
        return None;
    }
    let mut out = extranonce1.to_vec();
    for p in extranonce2_hex.chunks(2) {
        out.push(u8::from_str_radix(core::str::from_utf8(p).ok()?, 16).ok()?);
    }
    Some(out)
}

/// The works alive: each holds its template's transactions, megabytes on
/// mainnet (the GitHub update waits for them to be gone).
static LIVE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn live_works() -> usize {
    LIVE.load(core::sync::atomic::Ordering::Acquire)
}

#[derive(Debug)]
struct Live;

impl Live {
    fn new() -> Self {
        LIVE.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Live
    }
}

impl Clone for Live {
    fn clone(&self) -> Self {
        Live::new()
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
}

/// A template made ready for mining: its coinbase (around
/// `extranonce1` plus the miner's extranonce2) and merkle branches.
#[derive(Clone, Debug)]
pub struct Work {
    pub template: Template,
    pub coinbase: Coinbase,
    pub branches: Vec<[u8; 32]>,
    pub extranonce1: Vec<u8>,
    _live: Live,
}

impl Work {
    /// `extranonce1` keeps miners with the same payout address apart (their
    /// coinbases, and so their work, would be the same otherwise);
    /// `extranonce2_len` bytes are rolled by the job task.
    pub fn new(
        template: Template,
        payout_script: &[u8],
        tag: &[u8],
        extranonce1: &[u8],
        extranonce2_len: usize,
    ) -> Result<Self, Error> {
        let coinbase = Coinbase::new(
            &template,
            payout_script,
            tag,
            extranonce1.len() + extranonce2_len,
        )?;
        let txids: Vec<[u8; 32]> = template.transactions.iter().map(|t| t.txid).collect();
        Ok(Self {
            branches: merkle_branches(&txids),
            template,
            coinbase,
            extranonce1: extranonce1.to_vec(),
            _live: Live::new(),
        })
    }

    /// The job for the job pipeline (the SV2 extended job carries exactly
    /// these parts, in binary).
    pub fn job(&self, job_id: u32) -> crate::pool::stratum_v2::session::ExtendedJob {
        let t = &self.template;
        crate::pool::stratum_v2::session::ExtendedJob {
            job_id,
            version: t.version,
            prev_hash: t.prev_hash,
            ntime: t.curtime,
            nbits: t.bits,
            merkle_path: self.branches.clone(),
            coinbase_prefix: self.coinbase.prefix.clone(),
            coinbase_suffix: self.coinbase.suffix.clone(),
            extranonce_prefix: self.extranonce1.clone(),
        }
    }

    /// The share as a block: its header hash (internal order) and, if the
    /// hash meets the network target, the block for `submitblock`.
    pub fn solve(
        &self,
        extranonce2_hex: &[u8],
        ntime: u32,
        nonce: u32,
        version: u32,
    ) -> Option<([u8; 32], Option<Block<'_>>)> {
        let en = extranonce(&self.extranonce1, extranonce2_hex)?;
        if en.len() != self.coinbase.extranonce_len {
            return None;
        }
        let root = crate::mining::merkle_root(&self.coinbase.tx(&en), &self.branches);
        let t = &self.template;
        let mut h = header(t, &root, ntime, nonce);
        h[0..4].copy_from_slice(&version.to_le_bytes());
        let hash = sha256d(&h);
        let block =
            meets_target(&hash, &target(t.bits)).then(|| Block::new(t, &h, &self.coinbase, &en));
        Some((hash, block))
    }
}

/// The target of `bits` as a little-endian 256-bit number.
pub fn target(bits: u32) -> [u8; 32] {
    let mut t = [0u8; 32];
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x007f_ffff;
    for i in 0..3 {
        let byte = (mant >> (8 * i)) as u8;
        if let Some(pos) = (exp + i).checked_sub(3) {
            if pos < 32 {
                t[pos] = byte;
            }
        }
    }
    t
}

/// The header hash meets the target (both little-endian 256-bit numbers).
pub fn meets_target(hash: &[u8; 32], target: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if hash[i] != target[i] {
            return hash[i] < target[i];
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn height_push_like_bitcoin_core() {
        assert_eq!(height_push(0), [0x00]);
        assert_eq!(height_push(1), [0x51]);
        assert_eq!(height_push(16), [0x60]);
        assert_eq!(height_push(17), [0x01, 0x11]);
        assert_eq!(height_push(127), [0x01, 0x7f]);
        // the top bit set: a sign byte follows
        assert_eq!(height_push(128), [0x02, 0x80, 0x00]);
        assert_eq!(height_push(255), [0x02, 0xff, 0x00]);
        assert_eq!(height_push(256), [0x02, 0x00, 0x01]);
        assert_eq!(height_push(925_000), [0x03, 0x48, 0x1d, 0x0e]);
    }

    #[test]
    fn witness_commitment_of_a_mainnet_selection() {
        // the first 13 transactions of a mainnet template (wtxids in display
        // order); the commitment from an implementation that gave Core's
        // default_witness_commitment for all 4870 of that template
        const WTXIDS: [&str; 13] = [
            "239a1f59c4c56a2df54a4594b3ea449ce9668c0d7d9ac218545fcfc8365ed93e",
            "8fb50b9adb0b1412f35989bd63f924b6b732cc4bf66d225cc40145a65c142a8d",
            "8b854c58487cbd838bd1dfdc9dbe18194e6019d289eb3536a25fe4eaa4ecde26",
            "ae709041834fe06ad20426a0e4ab1b51fdc286606a7eb2fdefcd1cebc02dbe65",
            "e6ffa9c8c125accc1c79bf45390e2d78eef703e85b3306a53a0f5e51ff8b177d",
            "b37d49d76868f3b4cb24454a9723b9d581aab96a7f4f67b71bbf6cdbb48de800",
            "ca6dcfb966d26ec2d81df98ba715e74522b616430d81d92a2f7b1c9195bcdfcd",
            "7de7141d6d576790327e2ed7f1b5168876cbf43ce2cd335a5ccbc0c42bf1c39e",
            "537ca58e9312bff8b46d0acc397eacd9d8aae097599b6948e8b5dd7dabc6cb7d",
            "847bbbbcfffe301b53e10837f981fd87fe543501e10461a45016ab0b065d830a",
            "0a67257fc6de0ae330be45f4cd41166e5aa76e39f315d8811d04c376390f9a54",
            "ac84387b6a48ac51ba20e711dc69c0da9c47b299b50da32b0ca77138fa97aab6",
            "fceb3cc35b58a53611de8a1e7e4e7dbcd4607f766201869f8f12bc81f63ef3ec",
        ];
        let wtxids: Vec<[u8; 32]> = WTXIDS
            .iter()
            .map(|h| {
                let mut b: [u8; 32] = hex(h.as_bytes()).unwrap().try_into().unwrap();
                b.reverse();
                b
            })
            .collect();
        assert_eq!(
            witness_commitment(&wtxids),
            hex(b"6a24aa21a9edc161b8568aa0bcb83da65e4597e0dbf78cc4b7b47669012ae64b25470cd38978")
                .unwrap()
        );
        // no transactions: the coinbase's zero wtxid alone is the root
        let root = [0u8; 32];
        assert_eq!(
            witness_commitment(&[])[6..],
            sha256d(&[root, [0u8; 32]].concat())
        );
    }

    #[test]
    fn merkle_branches_give_the_full_root() {
        // the root over [coinbase, txids...] computed level by level equals
        // the coinbase hash folded with the branches
        let coinbase = sha256d(b"coinbase");
        for n in 0..9u8 {
            let txids: Vec<[u8; 32]> = (0..n).map(|i| sha256d(&[i])).collect();
            let mut level: Vec<[u8; 32]> = core::iter::once(coinbase)
                .chain(txids.iter().copied())
                .collect();
            while level.len() > 1 {
                if level.len() % 2 == 1 {
                    level.push(*level.last().unwrap());
                }
                level = level
                    .chunks(2)
                    .map(|p| sha256d(&[p[0], p[1]].concat()))
                    .collect();
            }
            let folded = merkle_branches(&txids)
                .iter()
                .fold(coinbase, |r, b| sha256d(&[r, *b].concat()));
            assert_eq!(folded, level[0], "{n} transactions");
        }
    }

    #[test]
    fn payout_scripts() {
        // BIP 173/350 test vectors
        assert_eq!(
            payout_script("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").map(|s| s[..2].to_vec()),
            Some(vec![0x00, 0x14])
        );
        assert_eq!(
            payout_script("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")
                .map(|s| s[..2].to_vec()),
            Some(vec![0x00, 0x20])
        );
        assert_eq!(
            payout_script("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
                .map(|s| s[..2].to_vec()),
            Some(vec![0x51, 0x20])
        );
        assert_eq!(
            payout_script("bcrt1qfqpfh2ezuuv9ak5qjp6tepxavlem77xszsj5zs").map(|s| s.len()),
            Some(22)
        );
        // P2PKH (genesis address), P2SH; a broken checksum is refused
        assert_eq!(
            payout_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").map(|s| s[..3].to_vec()),
            Some(vec![0x76, 0xa9, 0x14])
        );
        assert_eq!(
            payout_script("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").map(|s| s[..2].to_vec()),
            Some(vec![0xa9, 0x14])
        );
        assert_eq!(payout_script("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"), None);
        assert_eq!(
            payout_script("ltc1qw508d6qejxtdg4c5ksdxwrs8wq3r96w4zyv8a6"),
            None
        );
        assert_eq!(payout_script(""), None);
    }

    #[test]
    fn test_network_addresses() {
        for a in [
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "bcrt1qfqpfh2ezuuv9ak5qjp6tepxavlem77xszsj5zs",
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
        ] {
            assert!(is_test_network(a), "{a}");
        }
        for a in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            // a broken checksum, an account name, nothing
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfm",
            "nerdminer",
            "",
        ] {
            assert!(!is_test_network(a), "{a}");
        }
    }

    #[test]
    fn target_of_bits() {
        let t = target(0x207f_ffff);
        assert_eq!(&t[29..32], &[0xff, 0xff, 0x7f]);
        assert!(t[..29].iter().all(|&b| b == 0));
        let t = target(0x1d00_ffff); // difficulty 1
        assert_eq!(&t[26..29], &[0xff, 0xff, 0x00]);
    }

    #[test]
    fn coinbase_parts_and_witness_form() {
        let t = Template {
            height: 2,
            coinbase_value: 5_000_000_000,
            witness_commitment: Some(vec![0x6a, 0x01, 0xaa]),
            ..Default::default()
        };
        let cb = Coinbase::new(&t, &[0x51], b"nerd", 8).unwrap();
        let tx = cb.tx(&[0x11; 8]);
        // scriptSig: OP_2, push "nerd", 8 extranonce bytes
        assert_eq!(tx[41], 1 + 5 + 8);
        assert_eq!(&tx[42..48], &[0x52, 4, b'n', b'e', b'r', b'd']);
        let w = cb.tx_with_witness(&[0x11; 8]);
        assert_eq!(&w[4..6], &[0x00, 0x01]);
        assert_eq!(w.len(), tx.len() + 2 + 2 + 32);
        assert_eq!(&w[w.len() - 4..], &tx[tx.len() - 4..]);
        assert!(Coinbase::new(&t, &[0x51], &[0; 75], 32).is_err());
    }
}
