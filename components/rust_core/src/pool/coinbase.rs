//! Coinbase transaction decoder.
//!
//! Extracts block height, scriptsig (miner tag) and transaction outputs from
//! the coinbase data of a stratum `mining.notify`.
//!
//! This is a port of the former C component `coinbase_decoder`. It reproduces
//! the C behaviour exactly (verified by `tests/coinbase.rs`)
//! for well-formed input. Malformed input is handled as follows:
//!
//! * a coinbase_1 that ends inside the block height push is rejected with
//!   `ESP_ERR_INVALID_ARG`,
//! * an output script length that runs past the end of the data ends output
//!   parsing.

use core::ffi::{c_char, c_int, CStr};

use crate::util::cutil::hex2bin;

pub const MAX_SCRIPTSIG_LEN: usize = 256;

const BIP110_SIGNAL_BIT: u32 = 4;
const BIP110_SIGNAL_EXPIRY_BLOCK: u32 = 965_664;

// Bitcoin script opcodes
const OP_0: u8 = 0x00;
const OP_PUSHDATA_20: u8 = 0x14;
const OP_PUSHDATA_32: u8 = 0x20;
const OP_1: u8 = 0x51;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_HASH256: u8 = 0xaa;
const OP_CHECKSIG: u8 = 0xac;

/// `esp_err_t`
pub type EspErr = i32;
pub const ESP_OK: EspErr = 0;
pub const ESP_ERR_NO_MEM: EspErr = 0x101;
pub const ESP_ERR_INVALID_ARG: EspErr = 0x102;

/// `coinbase_result_t`
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CoinbaseResult {
    pub network_difficulty: f64,
    pub block_height: u32,
    /// NUL-terminated, non-printable characters replaced by '.'
    pub scriptsig: [c_char; MAX_SCRIPTSIG_LEN],
    pub total_value_satoshis: u64,
    pub user_value_satoshis: u64,
    pub bip54_signaling: bool,
    pub bip110_signaling: bool,
}

// Must match the static assertions in coinbase_decoder.h.
const _: () = assert!(core::mem::size_of::<CoinbaseResult>() == 296);
const _: () = assert!(core::mem::align_of::<CoinbaseResult>() == 8);
const _: () = assert!(core::mem::offset_of!(CoinbaseResult, total_value_satoshis) == 272);

impl CoinbaseResult {
    pub const fn zeroed() -> Self {
        Self {
            network_difficulty: 0.0,
            block_height: 0,
            scriptsig: [0; MAX_SCRIPTSIG_LEN],
            total_value_satoshis: 0,
            user_value_satoshis: 0,
            bip54_signaling: false,
            bip110_signaling: false,
        }
    }

    /// The scriptsig up to its NUL terminator.
    pub fn scriptsig_bytes(&self) -> &[u8] {
        // SAFETY: c_char and u8 have the same size and alignment.
        let bytes: &[u8; MAX_SCRIPTSIG_LEN] =
            unsafe { &*(&self.scriptsig as *const _ as *const _) };
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        &bytes[..end]
    }
}

impl Default for CoinbaseResult {
    fn default() -> Self {
        Self::zeroed()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidArg,
    NoMem,
}

impl Error {
    pub const fn code(self) -> EspErr {
        match self {
            Error::InvalidArg => ESP_ERR_INVALID_ARG,
            Error::NoMem => ESP_ERR_NO_MEM,
        }
    }
}

/// Network difficulty from nBits.
pub fn network_difficulty(nbits: u32) -> f64 {
    let mantissa = nbits & 0x007f_ffff;
    let exponent = (nbits >> 24) as i32;
    // powf maps to libm pow(), so the result is bit-identical to the C version.
    let target = mantissa as f64 * 256f64.powf((exponent - 3) as f64);
    (2f64.powf(208.0) * 65535.0) / target
}

/// `hex` starting at byte offset `byte_offset` (empty if past the end).
fn hex_from(hex: &[u8], byte_offset: usize) -> &[u8] {
    hex.get(byte_offset * 2..).unwrap_or(&[])
}

fn read_le<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// Bitcoin varint. Like the C version, returns 0 without advancing if no byte
/// is left, and returns 0 after consuming only the prefix byte if the value is
/// truncated.
fn decode_varint(data: &[u8], offset: &mut usize) -> u64 {
    let Some(&first) = data.get(*offset) else {
        return 0;
    };
    *offset += 1;
    let value = match first {
        0xfd => read_le::<2>(data, *offset).map(|b| u16::from_le_bytes(b) as u64),
        0xfe => read_le::<4>(data, *offset).map(|b| u32::from_le_bytes(b) as u64),
        0xff => read_le::<8>(data, *offset).map(u64::from_le_bytes),
        _ => return first as u64,
    };
    match value {
        Some(v) => {
            *offset += match first {
                0xfd => 2,
                0xfe => 4,
                _ => 8,
            };
            v
        }
        None => 0,
    }
}

/// The scriptPubKey an address pays to: P2PKH, P2SH, P2WPKH, P2WSH and P2TR
/// of the Bitcoin networks, and the Bitcoin Cash CashAddr forms (mainnet). Coinbase outputs are matched
/// against these raw bytes, which is case-correct for Base58 addresses,
/// unlike comparing address strings.
///
/// Like the C version, the Base58Check checksum is not verified.
fn address_to_script_pubkey(addr: &[u8]) -> Option<Vec<u8>> {
    if addr.is_empty() {
        return None;
    }

    // SegWit (bech32/bech32m) of the Bitcoin networks: "bc" (mainnet), "tb"
    // (testnet, signet), "bcrt" (regtest); anything else falls through to
    // CashAddr and Base58.
    if let Some((_, version, program)) = core::str::from_utf8(addr)
        .ok()
        .and_then(|s| bech32::segwit::decode(s).ok())
        .filter(|(hrp, _, _)| [bech32::hrp::BC, bech32::hrp::TB, bech32::hrp::BCRT].contains(hrp))
    {
        let prefix = match (version.to_u8(), program.len()) {
            (0, 20) => [OP_0, OP_PUSHDATA_20],
            (0, 32) => [OP_0, OP_PUSHDATA_32],
            (1, 32) => [OP_1, OP_PUSHDATA_32],
            _ => return None,
        };
        return Some([&prefix[..], &program].concat());
    }

    if let Some(spk) = cashaddr_to_script_pubkey(addr) {
        return Some(spk);
    }

    // Base58Check: [version][hash160(20)][checksum(4)]
    let raw = bs58::decode(addr)
        .into_vec()
        .ok()
        .filter(|raw| raw.len() == 25)?;
    let hash160 = &raw[1..21];
    // P2PKH and P2SH of mainnet (0x00, 0x05) and of the test networks
    // (0x6f, 0xc4)
    match raw[0] {
        0x00 | 0x6f => Some(
            [
                &[OP_DUP, OP_HASH160, OP_PUSHDATA_20][..],
                hash160,
                &[OP_EQUALVERIFY, OP_CHECKSIG],
            ]
            .concat(),
        ),
        0x05 | 0xc4 => Some([&[OP_HASH160, OP_PUSHDATA_20][..], hash160, &[OP_EQUAL]].concat()),
        _ => None,
    }
}

/// The scriptPubKey a mainnet Bitcoin Cash CashAddr address pays to:
/// P2PKH, P2SH with a 20-byte hash, or P2SH32 (`OP_HASH256 <32> OP_EQUAL`).
/// The `bitcoincash:` prefix may be left out. Other types (the CashTokens
/// forms) and other prefixes give `None`.
fn cashaddr_to_script_pubkey(addr: &[u8]) -> Option<Vec<u8>> {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const PREFIX: &[u8] = b"bitcoincash";

    // all lower or all upper case
    if addr.iter().any(u8::is_ascii_lowercase) && addr.iter().any(u8::is_ascii_uppercase) {
        return None;
    }
    let addr = addr.to_ascii_lowercase();
    let payload = match addr.iter().position(|&c| c == b':') {
        Some(i) if &addr[..i] == PREFIX => &addr[i + 1..],
        Some(_) => return None,
        None => &addr[..],
    };
    let values = payload
        .iter()
        .map(|c| CHARSET.iter().position(|x| x == c).map(|i| i as u8))
        .collect::<Option<Vec<u8>>>()?;
    // version byte, a 20-byte hash and the 8 checksum characters at least
    if values.len() < 42 {
        return None;
    }
    let checked = PREFIX
        .iter()
        .map(|c| c & 0x1f)
        .chain([0])
        .chain(values.iter().copied());
    if cashaddr_polymod(checked) != 0 {
        return None;
    }

    // 5-bit groups to bytes; the padding must be zero and under 5 bits
    let mut data = Vec::with_capacity(65);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in &values[..values.len() - 8] {
        acc = ((acc << 5) | u32::from(v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            data.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || acc & ((1 << bits) - 1) != 0 {
        return None;
    }

    let (&version, hash) = data.split_first()?;
    match (version, hash.len()) {
        (0x00, 20) => Some(
            [
                &[OP_DUP, OP_HASH160, OP_PUSHDATA_20][..],
                hash,
                &[OP_EQUALVERIFY, OP_CHECKSIG],
            ]
            .concat(),
        ),
        (0x08, 20) => Some([&[OP_HASH160, OP_PUSHDATA_20][..], hash, &[OP_EQUAL]].concat()),
        (0x0b, 32) => Some([&[OP_HASH256, OP_PUSHDATA_32][..], hash, &[OP_EQUAL]].concat()),
        _ => None,
    }
}

/// The CashAddr checksum (a BCH code over GF(2^5)); 0 for a valid address.
fn cashaddr_polymod(values: impl Iterator<Item = u8>) -> u64 {
    const GENERATOR: [u64; 5] = [
        0x98_f2bc_8e61,
        0x79_b76d_99e2,
        0xf3_3e5f_b3c4,
        0xae_2eab_e2a8,
        0x1e_4f43_e470,
    ];
    let mut c = 1u64;
    for d in values {
        let c0 = c >> 35;
        c = ((c & 0x07_ffff_ffff) << 5) ^ u64::from(d);
        for (i, g) in GENERATOR.iter().enumerate() {
            if (c0 >> i) & 1 != 0 {
                c ^= g;
            }
        }
    }
    c ^ 1
}

/// Decodes the coinbase of a `mining.notify` into `result`.
///
/// `coinbase_1`, `coinbase_2` and `extranonce1` are hex strings. As in the C
/// version, `result` is reset first and keeps whatever was decoded before an
/// error; running out of data in coinbase_2 is not an error.
#[allow(clippy::too_many_arguments)]
pub fn process(
    coinbase_1: &[u8],
    coinbase_2: &[u8],
    block_version: u32,
    nbits: u32,
    extranonce1: &[u8],
    extranonce2_len: i32,
    user_address: Option<&[u8]>,
    result: &mut CoinbaseResult,
) -> Result<(), Error> {
    *result = CoinbaseResult::zeroed();

    // 1. Difficulty
    result.network_difficulty = network_difficulty(nbits);

    // 2. coinbase_1: block height and scriptsig.
    // Skip version(4) + input count(1) + prevhash(32) + vout(4).
    let cb1_len = coinbase_1.len() / 2;
    let mut offset = 41;

    let mut byte = [0u8; 1];
    if cb1_len < offset + 1 {
        return Err(Error::InvalidArg);
    }
    hex2bin(hex_from(coinbase_1, offset), &mut byte);
    let scriptsig_len = byte[0] as usize;
    offset += 1;

    if cb1_len < offset + 1 {
        return Err(Error::InvalidArg);
    }
    hex2bin(hex_from(coinbase_1, offset), &mut byte);
    offset += 1;

    // heights 1 to 16 are OP_1 … OP_16 (Bitcoin Core's `CScript() << height`,
    // the GBT coinbase, regtest), else a push of 1 to 4 bytes
    let height_len = if (0x51..=0x60).contains(&byte[0]) {
        result.block_height = (byte[0] - 0x50) as u32;
        0
    } else {
        let height_len = byte[0] as usize;
        if !(1..=4).contains(&height_len) || cb1_len < offset + height_len {
            return Err(Error::InvalidArg);
        }
        let mut height = [0u8; 4];
        hex2bin(hex_from(coinbase_1, offset), &mut height[..height_len]);
        result.block_height = u32::from_le_bytes(height);
        height_len
    };
    offset += height_len;

    result.bip110_signaling = result.block_height < BIP110_SIGNAL_EXPIRY_BLOCK
        && block_version & (1 << BIP110_SIGNAL_BIT) != 0;

    // Remaining scriptsig length (without the block height push)
    if scriptsig_len < 1 + height_len {
        return Err(Error::InvalidArg);
    }
    // The C code does this arithmetic in int/size_t; wrapping i32 reproduces it.
    let tag_total = (scriptsig_len - 1 - height_len) as i32;
    let cb1_rest = (cb1_len - offset) as i32;
    let extranonces = ((extranonce1.len() / 2) as i32).wrapping_add(extranonce2_len);

    // If the scriptsig extends into coinbase_2, it covers the extranonces.
    let mut tag_len = tag_total;
    if cb1_rest < tag_len {
        tag_len = tag_len.wrapping_sub(extranonces);
    }

    // Miner tag
    if tag_len > 0 && (tag_len as usize) < MAX_SCRIPTSIG_LEN {
        let tag_len = tag_len as usize;
        let mut tag = [0u8; MAX_SCRIPTSIG_LEN];
        let tag1_len = tag_len.min(cb1_rest as usize);
        hex2bin(hex_from(coinbase_1, offset), &mut tag[..tag1_len]);

        let tag2_len = tag_len - tag1_len;
        if tag2_len > 0 && coinbase_2.len() / 2 >= tag2_len {
            hex2bin(coinbase_2, &mut tag[tag1_len..tag_len]);
        }

        for (dst, &b) in result.scriptsig.iter_mut().zip(&tag[..tag_len]) {
            *dst = if (0x20..=0x7e).contains(&b) { b } else { b'.' } as c_char;
        }
    }

    // 3. coinbase_2: outputs, after the rest of the scriptsig. A scriptsig
    // that does not cover the extranonces leaves the real outputs before
    // coinbase_2, which could fake them: decode no outputs then.
    let in_cb2 = (tag_total - cb1_rest).wrapping_sub(extranonces);
    if in_cb2 < 0 {
        return Ok(());
    }
    let cb2_offset = in_cb2 as usize;

    let cb2_len = coinbase_2.len() / 2;
    let mut cb2 = Vec::new();
    cb2.try_reserve_exact(cb2_len).map_err(|_| Error::NoMem)?;
    cb2.resize(cb2_len, 0);
    hex2bin(coinbase_2, &mut cb2);

    let mut offset = cb2_offset;

    // nSequence, for BIP-54 detection
    let Some(sequence) = read_le::<4>(&cb2, offset).map(u32::from_le_bytes) else {
        return Ok(()); // partial success: got block height and scriptsig
    };
    offset += 4;

    if offset >= cb2_len {
        return Ok(());
    }
    let num_outputs = decode_varint(&cb2, &mut offset);

    let user_spk = user_address.and_then(address_to_script_pubkey);

    // Sum all outputs, and those paying to the user's address
    let mut i = 0;
    while i < num_outputs && offset < cb2_len {
        let Some(value) = read_le::<8>(&cb2, offset).map(u64::from_le_bytes) else {
            break;
        };
        offset += 8;
        result.total_value_satoshis = result.total_value_satoshis.wrapping_add(value);

        if offset >= cb2_len {
            break;
        }
        let script_len = decode_varint(&cb2, &mut offset);
        let Some(script) = usize::try_from(script_len)
            .ok()
            .and_then(|len| offset.checked_add(len))
            .and_then(|end| cb2.get(offset..end))
        else {
            break;
        };

        if value > 0 && user_spk.as_deref() == Some(script) {
            result.user_value_satoshis = result.user_value_satoshis.wrapping_add(value);
        }

        offset += script.len();
        i += 1;
    }

    // nLockTime, for BIP-54 detection
    let lock_time = read_le::<4>(&cb2, offset).map_or(0, u32::from_le_bytes);

    result.bip54_signaling =
        result.block_height > 0 && lock_time == result.block_height - 1 && sequence != 0xffff_ffff;

    Ok(())
}

/// The decoder with the former C signature (the golden tests use it).
///
/// # Safety
/// The string arguments must be NULL or NUL-terminated, `result` must be NULL
/// or point to a writable `coinbase_result_t`.
pub unsafe extern "C" fn coinbase_process(
    coinbase_1: *const c_char,
    coinbase_2: *const c_char,
    block_version: u32,
    nbits: u32,
    extranonce1: *const c_char,
    extranonce2_len: c_int,
    user_address: *const c_char,
    result: *mut CoinbaseResult,
) -> EspErr {
    if coinbase_1.is_null() || coinbase_2.is_null() || extranonce1.is_null() || result.is_null() {
        return ESP_ERR_INVALID_ARG;
    }
    let cstr = |p: *const c_char| CStr::from_ptr(p).to_bytes();
    let user_address = (!user_address.is_null()).then(|| cstr(user_address));

    match process(
        cstr(coinbase_1),
        cstr(coinbase_2),
        block_version,
        nbits,
        cstr(extranonce1),
        extranonce2_len,
        user_address,
        &mut *result,
    ) {
        Ok(()) => ESP_OK,
        Err(e) => e.code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    fn unhex(s: &str) -> Vec<u8> {
        let mut out = vec![0; s.len() / 2];
        hex2bin(s.as_bytes(), &mut out);
        out
    }

    /// Builds coinbase_1/coinbase_2 hex as a pool would send them.
    struct Coinbase {
        height: u32,
        tag: Vec<u8>,
        extranonce1: Vec<u8>,
        extranonce2_len: usize,
        sequence: u32,
        outputs: Vec<(u64, Vec<u8>)>,
        lock_time: u32,
    }

    impl Coinbase {
        fn new(height: u32, tag: &[u8]) -> Self {
            Self {
                height,
                tag: tag.to_vec(),
                extranonce1: vec![0xaa; 4],
                extranonce2_len: 4,
                sequence: 0xffff_ffff,
                outputs: Vec::new(),
                lock_time: 0,
            }
        }

        /// (coinbase_1, coinbase_2), split at the extranonces after the tag.
        fn build(&self) -> (String, String) {
            let height = self.height.to_le_bytes();
            let height_len = 4 - height.iter().rev().take_while(|&&b| b == 0).count().min(3);
            let scriptsig_len =
                1 + height_len + self.tag.len() + self.extranonce1.len() + self.extranonce2_len;

            let mut cb1 = vec![1, 0, 0, 0, 1];
            cb1.extend([0; 32]);
            cb1.extend([0xff; 4]);
            cb1.push(scriptsig_len as u8);
            cb1.push(height_len as u8);
            cb1.extend(&height[..height_len]);
            cb1.extend(&self.tag);

            let mut cb2 = self.sequence.to_le_bytes().to_vec();
            cb2.push(self.outputs.len() as u8);
            for (value, spk) in &self.outputs {
                cb2.extend(value.to_le_bytes());
                cb2.push(spk.len() as u8);
                cb2.extend(spk);
            }
            cb2.extend(self.lock_time.to_le_bytes());
            (hex(&cb1), hex(&cb2))
        }

        fn process(&self, user_address: Option<&str>) -> (Result<(), Error>, CoinbaseResult) {
            let (cb1, cb2) = self.build();
            let mut result = CoinbaseResult::zeroed();
            let r = process(
                cb1.as_bytes(),
                cb2.as_bytes(),
                0x2000_0000,
                0x1703_4219,
                hex(&self.extranonce1).as_bytes(),
                self.extranonce2_len as i32,
                user_address.map(str::as_bytes),
                &mut result,
            );
            (r, result)
        }
    }

    // Test vectors from BIP-173 / BIP-350 and the genesis block.
    const P2PKH: (&str, &str) = (
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
    );
    const P2WPKH: (&str, &str) = (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    );
    const P2WSH: (&str, &str) = (
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    );
    const P2TR: (&str, &str) = (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    );

    #[test]
    fn all_bitcoin_networks_like_the_solo_mining_coinbase() {
        // the verification and the GBT coinbase decode addresses each on
        // their own; they must agree for every Bitcoin network
        for addr in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "bcrt1qfqpfh2ezuuv9ak5qjp6tepxavlem77xszsj5zs",
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
            "mfcHP2WMCVLsVZA8yrovmhMgxNFW9r98xw",
            "2MsLZ5FqqYpjM1Q1W4X81zMVZTF9gdbhVwd",
        ] {
            assert_eq!(
                address_to_script_pubkey(addr.as_bytes()),
                crate::pool::gbt::payout_script(addr),
                "{addr}"
            );
            assert!(
                address_to_script_pubkey(addr.as_bytes()).is_some(),
                "{addr}"
            );
        }
        // other networks' bech32 stays unknown
        assert_eq!(
            address_to_script_pubkey(b"ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9"),
            None
        );
    }

    #[test]
    fn addresses_to_script_pubkey() {
        for (addr, spk) in [P2PKH, P2WPKH, P2WSH, P2TR] {
            assert_eq!(
                address_to_script_pubkey(addr.as_bytes()),
                Some(unhex(spk)),
                "{addr}"
            );
        }
        let p2sh = address_to_script_pubkey(b"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap();
        assert_eq!(
            (p2sh.len(), p2sh[..2].to_vec(), p2sh[22]),
            (23, vec![OP_HASH160, OP_PUSHDATA_20], OP_EQUAL)
        );

        // testnet (since solo mining), the same program as on mainnet
        assert_eq!(
            address_to_script_pubkey(b"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"),
            address_to_script_pubkey(b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        );

        // mixed case, wrong witness program length, garbage
        for addr in [
            "bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            "not an address",
            "",
        ] {
            assert_eq!(address_to_script_pubkey(addr.as_bytes()), None, "{addr}");
        }
    }

    #[test]
    fn cashaddr_addresses_to_script_pubkey() {
        // the CashAddr spec vector and the genesis address hash
        for (addr, spk) in [
            (
                "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2",
                "76a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac988ac",
            ),
            (
                "qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2",
                "76a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac988ac",
            ),
            (
                "BITCOINCASH:QP3WJPA3TJLJ042Z2WV7HAHSLDGWHWY0RQ9SYWJPYY",
                "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
            ),
            (
                "bitcoincash:pp3wjpa3tjlj042z2wv7hahsldgwhwy0rqj4ep4zle",
                "a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1887",
            ),
            (
                "bitcoincash:pvqqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50p7h2c7ctj5",
                "aa20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f87",
            ),
        ] {
            assert_eq!(
                address_to_script_pubkey(addr.as_bytes()),
                Some(unhex(spk)),
                "{addr}"
            );
        }

        // testnet prefix, token-aware type, mixed case, bad checksum
        for addr in [
            "bchtest:pr6m7j9njldwwzlg9v7v53unlr4jkmx6eyvwc0uz5t",
            "bitcoincash:zp3wjpa3tjlj042z2wv7hahsldgwhwy0rqz6hsu8mh",
            "bitcoincash:qP3wjpa3tjlj042z2wv7hahsldgwhwy0rq9sywjpyy",
            "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg3",
        ] {
            assert_eq!(address_to_script_pubkey(addr.as_bytes()), None, "{addr}");
        }
    }

    #[test]
    fn sums_the_outputs_paying_a_cashaddr_user() {
        // a coinbase that pays every miner, as P2Pool on Bitcoin Cash does
        let mut cb = Coinbase::new(930_000, b"/P2Pool/");
        cb.outputs = vec![
            (
                200_000,
                unhex("76a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac988ac"),
            ),
            (
                150_000,
                unhex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac"),
            ),
            (
                50_000,
                unhex("76a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac988ac"),
            ),
        ];
        let (r, res) = cb.process(Some(
            "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2",
        ));
        assert_eq!(r, Ok(()));
        assert_eq!(res.total_value_satoshis, 400_000);
        assert_eq!(res.user_value_satoshis, 250_000);
    }

    #[test]
    fn decodes_height_tag_and_outputs() {
        let mut cb = Coinbase::new(870_000, b"/NerdMiner/\x01");
        cb.outputs = vec![
            (300_000_000, unhex(P2WPKH.1)),
            (12_500_000, unhex(P2TR.1)),
            (0, vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]),
            (1_000, unhex(P2WPKH.1)),
        ];
        let (r, res) = cb.process(Some(P2WPKH.0));
        assert_eq!(r, Ok(()));
        assert_eq!(res.block_height, 870_000);
        assert_eq!(res.scriptsig_bytes(), b"/NerdMiner/.");
        assert_eq!(res.total_value_satoshis, 312_501_000);
        assert_eq!(res.user_value_satoshis, 300_001_000);
        assert!(!res.bip54_signaling);
        assert!(!res.bip110_signaling);
        assert_eq!(res.network_difficulty, network_difficulty(0x1703_4219));
    }

    #[test]
    fn detects_bip54() {
        let mut cb = Coinbase::new(900_000, b"tag");
        cb.sequence = 0xffff_fffe;
        cb.lock_time = 899_999;
        assert!(cb.process(None).1.bip54_signaling);
        cb.sequence = 0xffff_ffff;
        assert!(!cb.process(None).1.bip54_signaling);
    }

    #[test]
    fn outputs_before_the_extranonces_are_not_faked_by_coinbase_2() {
        // A valid coinbase paying the pool everything: the scriptsig is the
        // height and "/evilpool/" only, the real outputs follow in
        // coinbase_1, the last one an OP_RETURN whose data covers the
        // extranonces and coinbase_2, which imitates one output to the user.
        let cb1 = concat!(
            "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff",
            "0e03481d0e2f6576696c706f6f6c2fffffffff03a735b31200000000160014111111111111111111",
            "11111111111111111111110000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa369",
            "53755c690689799962b48bebd836974e8cf90000000000000000316a"
        );
        let cb2 =
            "ffffffff01a735b31200000000160014751e76e8199196d454941c45d1b3a323f1433bd600000000";
        let user = Some(P2WPKH.0.as_bytes());
        let mut res = CoinbaseResult::zeroed();
        // v1 (extranonce1 + extranonce2) and v2 (extranonce prefix in coinbase_1)
        let sv2_cb1 = format!("{cb1}01020304");
        for (c1, en1) in [(cb1, &b"deadbeef"[..]), (sv2_cb1.as_str(), b"")] {
            let r = process(c1.as_bytes(), cb2.as_bytes(), 0, 0, en1, 8, user, &mut res);
            assert_eq!(r, Ok(()));
            assert_eq!(res.block_height, 925_000);
            assert_eq!(res.scriptsig_bytes(), b"/evilpool/");
            assert_eq!((res.user_value_satoshis, res.total_value_satoshis), (0, 0));
        }

        // the honest layout of the same payout still verifies
        let mut cb = Coinbase::new(925_000, b"/evilpool/");
        cb.outputs = vec![(313_734_567, unhex(P2WPKH.1))];
        let res = cb.process(Some(P2WPKH.0)).1;
        assert_eq!(
            (res.user_value_satoshis, res.total_value_satoshis),
            (313_734_567, 313_734_567)
        );
    }

    #[test]
    fn network_difficulty_matches_known_value() {
        // Difficulty 1 target
        assert_eq!(network_difficulty(0x1d00_ffff), 1.0);
    }

    #[test]
    fn rejects_truncated_block_height() {
        let (cb1, cb2) = Coinbase::new(870_000, b"").build();
        let mut result = CoinbaseResult::zeroed();
        let cut = &cb1.as_bytes()[..2 * 44]; // ends inside the 3-byte height push
        assert_eq!(
            process(cut, cb2.as_bytes(), 0, 0, b"", 0, None, &mut result),
            Err(Error::InvalidArg)
        );
    }

    #[test]
    fn huge_script_length_stops_parsing() {
        // One output whose script length (2^64 - 8) runs past any offset
        let script_len = [0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let cb2 = hex(&[
            &[0xff; 4][..],
            &[1],
            &[1, 0, 0, 0, 0, 0, 0, 0],
            &[0xff],
            &script_len,
            &[0; 8],
        ]
        .concat());
        let (cb1, _) = Coinbase::new(870_000, b"").build();
        let mut result = CoinbaseResult::zeroed();
        assert_eq!(
            process(
                cb1.as_bytes(),
                cb2.as_bytes(),
                0,
                0,
                b"aaaaaaaa",
                4,
                None,
                &mut result
            ),
            Ok(())
        );
        assert_eq!(result.total_value_satoshis, 1);
    }
}
