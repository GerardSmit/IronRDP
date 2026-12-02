//! Standard RDP Security: RC4 encryption and MAC protection of slow-path and fast-path PDUs.
//!
//! Implements the non-FIPS variants of [\[MS-RDPBCGR\] 5.3]: server certificate handling, the Security
//! Exchange PDU, session key derivation, the MAC, and the encryption of every PDU sent after the
//! exchange.
//!
//! [\[MS-RDPBCGR\] 5.3]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/d1d1cb7e-f0ed-4bba-8a6a-d5a8bd3d6c6d

#[cfg(test)]
mod tests;

use core::fmt;
use std::borrow::Cow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ironrdp_core::{
    Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, cast_length, decode, encode_vec, ensure_size,
    invalid_field_err,
};
use md5::Digest as _;
use num_bigint::BigUint;
use sha1::Digest as _;

use super::rc4::Rc4;
use crate::gcc::{EncryptionLevel, EncryptionMethod, ServerSecurityData};
use crate::mcs::{McsMessage, SendDataIndication, SendDataRequest};
use crate::rdp::headers::{BasicSecurityHeader, BasicSecurityHeaderFlags};
use crate::x224::X224;

/// Size of the client and server randoms ([MS-RDPBCGR] 2.2.1.4.3 and 2.2.1.10.1).
pub const RANDOM_SIZE: usize = 32;

/// A key is replaced after this many PDUs in the same direction ([MS-RDPBCGR] 5.3.7).
const KEY_UPDATE_INTERVAL: u32 = 4096;

const MAC_SIZE: usize = 8;
const SECURITY_HEADER_SIZE: usize = 4;
const ENCRYPTED_SECURITY_HEADER_SIZE: usize = SECURITY_HEADER_SIZE + MAC_SIZE;
const EXCHANGE_PADDING_SIZE: usize = 8;

const MIN_MODULUS_BITS: u64 = 512;
const MAX_CERTIFICATE_COUNT: usize = 200;

const PAD1: [u8; 40] = [0x36; 40];
const PAD2: [u8; 48] = [0x5c; 48];

const FAST_PATH_SECURE_CHECKSUM: u8 = 0x1;
const FAST_PATH_ENCRYPTED: u8 = 0x2;
const FAST_PATH_FLAGS_SHIFT: u32 = 6;
const FAST_PATH_ACTION_MASK: u8 = 0x03;
const FAST_PATH_NUM_EVENTS_SHIFT: u32 = 2;
const FAST_PATH_NUM_EVENTS_MASK: u8 = 0x0F;
const TPKT_VERSION: u8 = 0x03;

const CERT_CHAIN_VERSION_MASK: u32 = 0x7FFF_FFFF;
const CERT_CHAIN_VERSION_1: u32 = 1;
const CERT_CHAIN_VERSION_2: u32 = 2;
const SIGNATURE_ALGORITHM_RSA: u32 = 1;
const KEY_EXCHANGE_ALGORITHM_RSA: u32 = 1;
const BLOB_TYPE_RSA_KEY: u16 = 6;
const BLOB_TYPE_RSA_SIGNATURE: u16 = 8;
const RSA_MAGIC: u32 = 0x3141_5352;
const RSA_KEY_PADDING_SIZE: usize = 8;

/// Modulus of the Terminal Services signing key, little-endian ([MS-RDPBCGR] 5.3.3.1.1).
const TERMINAL_SERVICES_MODULUS: [u8; 64] = [
    0x3d, 0x3a, 0x5e, 0xbd, 0x72, 0x43, 0x3e, 0xc9, 0x4d, 0xbb, 0xc1, 0x1e, 0x4a, 0xba, 0x5f, 0xcb, 0x3e, 0x88, 0x20,
    0x87, 0xef, 0xf5, 0xc1, 0xe2, 0xd7, 0xb7, 0x6b, 0x9a, 0xf2, 0x52, 0x45, 0x95, 0xce, 0x63, 0x65, 0x6b, 0x58, 0x3a,
    0xfe, 0xef, 0x7c, 0xe7, 0xbf, 0xfe, 0x3d, 0xf6, 0x5c, 0x7d, 0x6c, 0x5e, 0x06, 0x09, 0x1a, 0xf5, 0x61, 0xbb, 0x20,
    0x93, 0x09, 0x5f, 0x05, 0x6d, 0xea, 0x87,
];

/// Public exponent of the Terminal Services signing key.
const TERMINAL_SERVICES_EXPONENT: u32 = 0xC088_7B5B;

/// Error raised while establishing or using Standard RDP Security.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityError {
    /// The server selected FIPS 140-1 encryption, which is not supported.
    FipsNotSupported,
    /// The server selected an encryption method or level that cannot be used.
    UnsupportedEncryption(&'static str),
    /// The Server Security Data lacks something required for the Security Exchange.
    MissingServerData(&'static str),
    /// The server certificate is malformed or unusable.
    InvalidCertificate(&'static str),
    /// The proprietary server certificate was not signed with the Terminal Services key.
    InvalidCertificateSignature,
    /// A PDU is malformed.
    Malformed(&'static str),
    /// The MAC of a received PDU does not match its content.
    IntegrityCheckFailed,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FipsNotSupported => write!(f, "FIPS 140-1 encryption is not supported"),
            Self::UnsupportedEncryption(reason) => write!(f, "unsupported encryption: {reason}"),
            Self::MissingServerData(what) => write!(f, "server security data is missing {what}"),
            Self::InvalidCertificate(reason) => write!(f, "invalid server certificate: {reason}"),
            Self::InvalidCertificateSignature => {
                write!(f, "server certificate is not signed with the Terminal Services key")
            }
            Self::Malformed(what) => write!(f, "malformed {what}"),
            Self::IntegrityCheckFailed => write!(f, "message authentication code mismatch"),
        }
    }
}

impl core::error::Error for SecurityError {}

/// What was negotiated by Standard RDP Security with RC4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacySecurityInfo {
    /// Strength of the RC4 keys: 40, 56 or 128.
    pub key_length_bits: u16,
    /// Encryption level the server enforces.
    pub encryption_level: EncryptionLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyStrength {
    Bits40,
    Bits56,
    Bits128,
}

impl KeyStrength {
    fn from_method(method: EncryptionMethod) -> Result<Self, SecurityError> {
        if method.contains(EncryptionMethod::FIPS) {
            return Err(SecurityError::FipsNotSupported);
        }

        if method == EncryptionMethod::BIT_40 {
            Ok(Self::Bits40)
        } else if method == EncryptionMethod::BIT_56 {
            Ok(Self::Bits56)
        } else if method == EncryptionMethod::BIT_128 {
            Ok(Self::Bits128)
        } else {
            Err(SecurityError::UnsupportedEncryption(
                "the server must select exactly one of the 40, 56 or 128-bit methods",
            ))
        }
    }

    fn bits(self) -> u16 {
        match self {
            Self::Bits40 => 40,
            Self::Bits56 => 56,
            Self::Bits128 => 128,
        }
    }

    /// Length of the RC4 and MAC keys in bytes.
    fn key_len(self) -> usize {
        match self {
            Self::Bits40 | Self::Bits56 => 8,
            Self::Bits128 => 16,
        }
    }

    /// Replaces the leading bytes of a 64-bit key with the fixed salt that limits its strength.
    fn reduce(self, key: &mut [u8]) {
        match self {
            Self::Bits40 => key[..3].copy_from_slice(&[0xD1, 0x26, 0x9E]),
            Self::Bits56 => key[0] = 0xD1,
            Self::Bits128 => {}
        }
    }

    fn finalize_key(self, key128: &[u8]) -> Vec<u8> {
        let mut key = key128[..self.key_len()].to_vec();
        self.reduce(&mut key);
        key
    }
}

fn md5_digest(parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = md5::Md5::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();

    let mut out = [0; 16];
    out.copy_from_slice(&digest);
    out
}

fn sha1_digest(parts: &[&[u8]]) -> [u8; 20] {
    let mut hasher = sha1::Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    let digest = hasher.finalize();

    let mut out = [0; 20];
    out.copy_from_slice(&digest);
    out
}

/// `SaltedHash(S, I) = MD5(S + SHA(I + S + ClientRandom + ServerRandom))` ([MS-RDPBCGR] 5.3.5.1).
fn salted_hash(
    secret: &[u8],
    input: &[u8],
    client_random: &[u8; RANDOM_SIZE],
    server_random: &[u8; RANDOM_SIZE],
) -> [u8; 16] {
    let sha = sha1_digest(&[input, secret, client_random, server_random]);
    md5_digest(&[secret, &sha])
}

fn salted_hash_48(
    secret: &[u8],
    inputs: [&[u8]; 3],
    client_random: &[u8; RANDOM_SIZE],
    server_random: &[u8; RANDOM_SIZE],
) -> [u8; 48] {
    let mut out = [0; 48];
    for (chunk, input) in out.chunks_exact_mut(16).zip(inputs) {
        chunk.copy_from_slice(&salted_hash(secret, input, client_random, server_random));
    }
    out
}

/// MAC of [MS-RDPBCGR] 5.3.6.1.1, or its salted variant of 5.3.6.1.2 when `checksum_count` is set.
fn mac_signature(mac_key: &[u8], data: &[u8], checksum_count: Option<u32>) -> [u8; MAC_SIZE] {
    let data_length = u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes();
    let count = checksum_count.map(u32::to_le_bytes);

    let mut parts: Vec<&[u8]> = vec![mac_key, &PAD1, &data_length, data];
    if let Some(count) = &count {
        parts.push(count);
    }
    let sha = sha1_digest(&parts);
    let digest = md5_digest(&[mac_key, &PAD2, &sha]);

    let mut mac = [0; MAC_SIZE];
    mac.copy_from_slice(&digest[..MAC_SIZE]);
    mac
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

/// Next session key as defined by [MS-RDPBCGR] 5.3.7.
fn update_key(strength: KeyStrength, initial_key: &[u8], current_key: &[u8]) -> Vec<u8> {
    let sha = sha1_digest(&[initial_key, &PAD1, current_key]);
    let digest = md5_digest(&[initial_key, &PAD2, &sha]);

    let key_material = &digest[..strength.key_len()];
    let mut key = Rc4::new(key_material).process(key_material);
    strength.reduce(&mut key);
    key
}

/// One direction of the RC4 stream.
struct Cipher {
    initial_key: Vec<u8>,
    key: Vec<u8>,
    rc4: Rc4,
    use_count: u32,
    total_count: u32,
}

impl Cipher {
    fn new(key: Vec<u8>) -> Self {
        Self {
            rc4: Rc4::new(&key),
            initial_key: key.clone(),
            key,
            use_count: 0,
            total_count: 0,
        }
    }

    fn apply(&mut self, strength: KeyStrength, data: &[u8]) -> Vec<u8> {
        if self.use_count == KEY_UPDATE_INTERVAL {
            self.key = update_key(strength, &self.initial_key, &self.key);
            self.rc4 = Rc4::new(&self.key);
            self.use_count = 0;
        }

        self.use_count += 1;
        self.total_count = self.total_count.wrapping_add(1);
        self.rc4.process(data)
    }
}

struct Inner {
    strength: KeyStrength,
    level: EncryptionLevel,
    mac_key: Vec<u8>,
    encrypt: Cipher,
    decrypt: Cipher,
    salted_mac: bool,
}

/// Keys and counters protecting one connection with Standard RDP Security.
///
/// The handle is cheap to clone, and every clone shares the same RC4 streams. This matters because
/// the streams are sequential: PDUs must be protected and unprotected in the order in which they
/// are sent and received.
#[derive(Clone)]
pub struct SecurityContext(Arc<Mutex<Inner>>);

impl fmt::Debug for SecurityContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let info = self.info();
        f.debug_struct("SecurityContext")
            .field("key_length_bits", &info.key_length_bits)
            .field("encryption_level", &info.encryption_level)
            .finish_non_exhaustive()
    }
}

/// A slow-path PDU after decryption and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsealedSlowPath {
    /// Security header flags with the encryption related ones removed.
    pub flags: u16,
    /// Data following the security header.
    pub payload: Vec<u8>,
}

impl SecurityContext {
    /// Derives the client side of the session keys ([MS-RDPBCGR] 5.3.5.1).
    pub fn new(
        method: EncryptionMethod,
        level: EncryptionLevel,
        client_random: &[u8; RANDOM_SIZE],
        server_random: &[u8; RANDOM_SIZE],
    ) -> Result<Self, SecurityError> {
        Self::with_role(method, level, client_random, server_random, false)
    }

    fn with_role(
        method: EncryptionMethod,
        level: EncryptionLevel,
        client_random: &[u8; RANDOM_SIZE],
        server_random: &[u8; RANDOM_SIZE],
        server_side: bool,
    ) -> Result<Self, SecurityError> {
        let strength = KeyStrength::from_method(method)?;

        let mut pre_master_secret = [0; 48];
        pre_master_secret[..24].copy_from_slice(&client_random[..24]);
        pre_master_secret[24..].copy_from_slice(&server_random[..24]);

        let master_secret = salted_hash_48(&pre_master_secret, [b"A", b"BB", b"CCC"], client_random, server_random);
        let session_key_blob = salted_hash_48(&master_secret, [b"X", b"YY", b"ZZZ"], client_random, server_random);

        let mac_key = strength.finalize_key(&session_key_blob[..16]);
        let client_decrypt_key = md5_digest(&[&session_key_blob[16..32], client_random, server_random]);
        let client_encrypt_key = md5_digest(&[&session_key_blob[32..48], client_random, server_random]);

        let client_decrypt_key = strength.finalize_key(&client_decrypt_key);
        let client_encrypt_key = strength.finalize_key(&client_encrypt_key);

        let (encrypt_key, decrypt_key) = if server_side {
            (client_decrypt_key, client_encrypt_key)
        } else {
            (client_encrypt_key, client_decrypt_key)
        };

        Ok(Self(Arc::new(Mutex::new(Inner {
            strength,
            level,
            mac_key,
            encrypt: Cipher::new(encrypt_key),
            decrypt: Cipher::new(decrypt_key),
            salted_mac: false,
        }))))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What was negotiated.
    pub fn info(&self) -> LegacySecurityInfo {
        let inner = self.lock();

        LegacySecurityInfo {
            key_length_bits: inner.strength.bits(),
            encryption_level: inner.level,
        }
    }

    /// Selects the salted MAC of [MS-RDPBCGR] 5.3.6.1.2 for PDUs sent from now on.
    ///
    /// PDUs received with the salted MAC flag are always verified accordingly.
    pub fn set_salted_mac(&self, enabled: bool) {
        self.lock().salted_mac = enabled;
    }

    /// Protects the data of a slow-path PDU.
    ///
    /// Returns the security header followed by the MAC and the encrypted `payload`. `flags` are the
    /// header flags the PDU carries besides `SEC_ENCRYPT` (for example `SEC_INFO_PKT`).
    pub fn seal_slow_path(&self, flags: BasicSecurityHeaderFlags, payload: &[u8]) -> Vec<u8> {
        let mut inner = self.lock();
        let Inner {
            strength,
            mac_key,
            encrypt,
            salted_mac,
            ..
        } = &mut *inner;

        let mut flags = flags | BasicSecurityHeaderFlags::ENCRYPT;
        if *salted_mac {
            flags |= BasicSecurityHeaderFlags::SECURE_CHECKSUM;
        }

        let mac = mac_signature(mac_key, payload, salted_mac.then_some(encrypt.total_count));
        let encrypted = encrypt.apply(*strength, payload);

        let mut out = Vec::with_capacity(ENCRYPTED_SECURITY_HEADER_SIZE + encrypted.len());
        out.extend_from_slice(&flags.bits().to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&mac);
        out.extend_from_slice(&encrypted);
        out
    }

    /// Removes the protection of a slow-path PDU received from the server.
    ///
    /// `user_data` starts with the security header. PDUs without the `SEC_ENCRYPT` flag are
    /// returned as they are, which is what a server at the low encryption level sends.
    pub fn unseal_slow_path(&self, user_data: &[u8]) -> Result<UnsealedSlowPath, SecurityError> {
        if user_data.len() < SECURITY_HEADER_SIZE {
            return Err(SecurityError::Malformed("security header"));
        }

        let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
        let encrypt = BasicSecurityHeaderFlags::ENCRYPT.bits();

        if flags & encrypt == 0 {
            return Ok(UnsealedSlowPath {
                flags,
                payload: user_data[SECURITY_HEADER_SIZE..].to_vec(),
            });
        }

        if user_data.len() < ENCRYPTED_SECURITY_HEADER_SIZE {
            return Err(SecurityError::Malformed("encrypted security header"));
        }

        let salted = flags & BasicSecurityHeaderFlags::SECURE_CHECKSUM.bits() != 0;
        let (mac, encrypted) = user_data[SECURITY_HEADER_SIZE..].split_at(MAC_SIZE);

        let payload = self.decrypt_and_verify(encrypted, mac, salted)?;

        Ok(UnsealedSlowPath {
            flags: flags & !(encrypt | BasicSecurityHeaderFlags::SECURE_CHECKSUM.bits()),
            payload,
        })
    }

    fn decrypt_and_verify(&self, encrypted: &[u8], mac: &[u8], salted: bool) -> Result<Vec<u8>, SecurityError> {
        let mut inner = self.lock();
        let Inner {
            strength,
            mac_key,
            decrypt,
            ..
        } = &mut *inner;

        let checksum_count = decrypt.total_count;
        let plain = decrypt.apply(*strength, encrypted);

        let expected = mac_signature(mac_key, &plain, salted.then_some(checksum_count));
        if !constant_time_eq(&expected, mac) {
            return Err(SecurityError::IntegrityCheckFailed);
        }

        Ok(plain)
    }

    /// Protects one complete outgoing frame.
    ///
    /// X.224 frames carrying an MCS Send Data Request get their user data protected;
    /// `user_data_has_security_header` tells whether it already starts with a security header (a
    /// Client Info PDU does, a Share Control PDU does not). PDUs flagged `SEC_LICENSE_PKT` are left
    /// readable, as licensing PDUs are protected by their own mechanism. Other MCS PDUs are returned
    /// unchanged. Fast-path input frames have their events protected.
    pub fn seal_frame(&self, frame: &[u8], user_data_has_security_header: bool) -> Result<Vec<u8>, SecurityError> {
        match frame.first() {
            Some(&TPKT_VERSION) => {
                let mcs = decode::<X224<McsMessage<'_>>>(frame)
                    .map_err(|_| SecurityError::Malformed("MCS Send Data Request"))?
                    .0;

                match mcs {
                    McsMessage::SendDataRequest(request) => {
                        let user_data = self.seal_user_data(&request.user_data, user_data_has_security_header)?;

                        encode_vec(&X224(McsMessage::SendDataRequest(SendDataRequest {
                            initiator_id: request.initiator_id,
                            channel_id: request.channel_id,
                            user_data: Cow::Owned(user_data),
                        })))
                        .map_err(|_| SecurityError::Malformed("MCS Send Data Request"))
                    }
                    _ => Ok(frame.to_vec()),
                }
            }
            Some(first) if first & FAST_PATH_ACTION_MASK == 0 => self.seal_fast_path_input(frame),
            _ => Err(SecurityError::Malformed("frame")),
        }
    }

    /// Protects every frame of a buffer holding consecutive outgoing frames.
    pub fn seal_frames(&self, frames: &[u8], user_data_has_security_header: bool) -> Result<Vec<u8>, SecurityError> {
        let mut out = Vec::with_capacity(frames.len() + ENCRYPTED_SECURITY_HEADER_SIZE);
        let mut rest = frames;

        while !rest.is_empty() {
            let length = frame_length(rest)?;
            let (frame, tail) = rest.split_at(length);

            out.extend_from_slice(&self.seal_frame(frame, user_data_has_security_header)?);
            rest = tail;
        }

        Ok(out)
    }

    fn seal_user_data(&self, user_data: &[u8], has_security_header: bool) -> Result<Vec<u8>, SecurityError> {
        if !has_security_header {
            return Ok(self.seal_slow_path(BasicSecurityHeaderFlags::empty(), user_data));
        }

        if user_data.len() < SECURITY_HEADER_SIZE {
            return Err(SecurityError::Malformed("security header"));
        }

        let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
        let flags_hi = u16::from_le_bytes([user_data[2], user_data[3]]);
        let flags = BasicSecurityHeaderFlags::from_bits_retain(flags);

        if flags.contains(BasicSecurityHeaderFlags::LICENSE_PKT) {
            return Ok(user_data.to_vec());
        }
        if flags_hi != 0 {
            return Err(SecurityError::Malformed("security header flags"));
        }

        Ok(self.seal_slow_path(flags, &user_data[SECURITY_HEADER_SIZE..]))
    }

    /// Removes the protection of one complete incoming frame.
    ///
    /// X.224 frames carrying an MCS Send Data Indication are decrypted. The result keeps the
    /// security header only if it carries a flag besides the encryption ones (licensing,
    /// multitransport, auto-detect and similar PDUs), which is the layout Enhanced RDP Security
    /// uses. Otherwise the user data is the bare PDU. Fast-path output frames are decrypted and
    /// their encryption flags cleared. Anything else is returned as it is.
    pub fn unseal_frame<'a>(&self, frame: &'a [u8]) -> Result<Cow<'a, [u8]>, SecurityError> {
        match frame.first() {
            Some(&TPKT_VERSION) => {
                let mcs = decode::<X224<McsMessage<'_>>>(frame)
                    .map_err(|_| SecurityError::Malformed("MCS Send Data Indication"))?
                    .0;

                match mcs {
                    McsMessage::SendDataIndication(indication) => {
                        let unsealed = self.unseal_slow_path(&indication.user_data)?;

                        let user_data = if unsealed.flags == 0 {
                            unsealed.payload
                        } else {
                            let mut user_data = Vec::with_capacity(SECURITY_HEADER_SIZE + unsealed.payload.len());
                            user_data.extend_from_slice(&unsealed.flags.to_le_bytes());
                            user_data.extend_from_slice(&[0, 0]);
                            user_data.extend_from_slice(&unsealed.payload);
                            user_data
                        };

                        encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
                            initiator_id: indication.initiator_id,
                            channel_id: indication.channel_id,
                            user_data: Cow::Owned(user_data),
                        })))
                        .map(Cow::Owned)
                        .map_err(|_| SecurityError::Malformed("MCS Send Data Indication"))
                    }
                    _ => Ok(Cow::Borrowed(frame)),
                }
            }
            Some(first) if first & FAST_PATH_ACTION_MASK == 0 => match self.unseal_fast_path_output(frame)? {
                Some(plain) => Ok(Cow::Owned(plain)),
                None => Ok(Cow::Borrowed(frame)),
            },
            _ => Ok(Cow::Borrowed(frame)),
        }
    }

    /// Protects a fast-path input frame ([MS-RDPBCGR] 2.2.8.1.2).
    pub fn seal_fast_path_input(&self, frame: &[u8]) -> Result<Vec<u8>, SecurityError> {
        let layout = FastPathLayout::parse(frame)?;

        if layout.flags != 0 {
            return Err(SecurityError::Malformed("fast-path input header"));
        }

        // The number of events is carried in the header when it fits in four bits, and in a
        // separate byte (placed after the signature) otherwise.
        let (num_events_byte, events) =
            if layout.header & (FAST_PATH_NUM_EVENTS_MASK << FAST_PATH_NUM_EVENTS_SHIFT) == 0 {
                let (num_events, events) = layout
                    .body
                    .split_first()
                    .ok_or(SecurityError::Malformed("fast-path input header"))?;
                (Some(*num_events), events)
            } else {
                (None, layout.body)
            };

        let (flags, mac, encrypted) = {
            let mut inner = self.lock();
            let Inner {
                strength,
                mac_key,
                encrypt,
                salted_mac,
                ..
            } = &mut *inner;

            let mac = mac_signature(mac_key, events, salted_mac.then_some(encrypt.total_count));
            let encrypted = encrypt.apply(*strength, events);

            let mut flags = FAST_PATH_ENCRYPTED;
            if *salted_mac {
                flags |= FAST_PATH_SECURE_CHECKSUM;
            }

            (flags, mac, encrypted)
        };

        let mut body = Vec::with_capacity(MAC_SIZE + 1 + encrypted.len());
        body.extend_from_slice(&mac);
        body.extend(num_events_byte);
        body.extend_from_slice(&encrypted);

        let header = (layout.header & !(0x03 << FAST_PATH_FLAGS_SHIFT)) | (flags << FAST_PATH_FLAGS_SHIFT);
        fast_path_frame(header, &body)
    }

    /// Removes the protection of a fast-path output frame ([MS-RDPBCGR] 2.2.9.1.2).
    ///
    /// Returns `None` when the frame is not encrypted.
    pub fn unseal_fast_path_output(&self, frame: &[u8]) -> Result<Option<Vec<u8>>, SecurityError> {
        let layout = FastPathLayout::parse(frame)?;

        if layout.flags & FAST_PATH_ENCRYPTED == 0 {
            return Ok(None);
        }

        if layout.body.len() < MAC_SIZE {
            return Err(SecurityError::Malformed("fast-path output header"));
        }

        let (mac, encrypted) = layout.body.split_at(MAC_SIZE);
        let salted = layout.flags & FAST_PATH_SECURE_CHECKSUM != 0;
        let updates = self.decrypt_and_verify(encrypted, mac, salted)?;

        let header = layout.header & !(0x03 << FAST_PATH_FLAGS_SHIFT);
        fast_path_frame(header, &updates).map(Some)
    }
}

/// Parsed layout of a fast-path frame.
struct FastPathLayout<'a> {
    header: u8,
    flags: u8,
    body: &'a [u8],
}

impl<'a> FastPathLayout<'a> {
    fn parse(frame: &'a [u8]) -> Result<Self, SecurityError> {
        let malformed = SecurityError::Malformed("fast-path header");

        let header = *frame.first().ok_or_else(|| malformed.clone())?;
        let (length, length_size) = read_per_length(&frame[1..]).ok_or_else(|| malformed.clone())?;

        if length != frame.len() {
            return Err(malformed);
        }

        Ok(Self {
            header,
            flags: header >> FAST_PATH_FLAGS_SHIFT,
            body: &frame[1 + length_size..],
        })
    }
}

/// PER-style length of a fast-path PDU: one byte below 0x80, two bytes otherwise.
fn read_per_length(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;

    if first & 0x80 == 0 {
        Some((usize::from(first), 1))
    } else {
        let second = *data.get(1)?;
        Some(((usize::from(first & 0x7F) << 8) | usize::from(second), 2))
    }
}

fn fast_path_frame(header: u8, body: &[u8]) -> Result<Vec<u8>, SecurityError> {
    let too_long = SecurityError::Malformed("fast-path frame length");

    let short_total = 2 + body.len();
    let mut out = Vec::with_capacity(short_total + 1);
    out.push(header);

    if short_total < 0x80 {
        out.push(u8::try_from(short_total).map_err(|_| too_long)?);
    } else {
        let total = u16::try_from(short_total + 1).map_err(|_| too_long.clone())?;
        if total > 0x7FFF {
            return Err(too_long);
        }
        out.extend_from_slice(&(total | 0x8000).to_be_bytes());
    }

    out.extend_from_slice(body);
    Ok(out)
}

/// Length of the first frame of a buffer, for X.224 and fast-path frames.
fn frame_length(data: &[u8]) -> Result<usize, SecurityError> {
    let malformed = SecurityError::Malformed("frame header");

    let length = match data.first() {
        Some(&TPKT_VERSION) => {
            let bytes = data.get(2..4).ok_or_else(|| malformed.clone())?;
            usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
        }
        Some(first) if first & FAST_PATH_ACTION_MASK == 0 => {
            read_per_length(&data[1..]).ok_or_else(|| malformed.clone())?.0
        }
        _ => return Err(malformed),
    };

    if length == 0 || length > data.len() {
        return Err(malformed);
    }

    Ok(length)
}

/// Security Exchange PDU Data (TS_SECURITY_PACKET, [MS-RDPBCGR] 2.2.1.10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityExchangePdu {
    /// The client random, RSA-encrypted with the server public key, little-endian.
    pub encrypted_client_random: Vec<u8>,
}

impl SecurityExchangePdu {
    const NAME: &'static str = "SecurityExchangePdu";

    const FIXED_PART_SIZE: usize = BasicSecurityHeader::FIXED_PART_SIZE + 4 /* length */;
}

impl Encode for SecurityExchangePdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        BasicSecurityHeader {
            flags: BasicSecurityHeaderFlags::EXCHANGE_PKT,
        }
        .encode(dst)?;

        dst.write_u32(cast_length!(
            "length",
            self.encrypted_client_random.len() + EXCHANGE_PADDING_SIZE,
            in: dst
        )?);
        dst.write_slice(&self.encrypted_client_random);
        dst.write_slice(&[0; EXCHANGE_PADDING_SIZE]);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE + self.encrypted_client_random.len() + EXCHANGE_PADDING_SIZE
    }
}

impl<'de> Decode<'de> for SecurityExchangePdu {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_size!(in: src, size: Self::FIXED_PART_SIZE);

        let header = BasicSecurityHeader::decode(src)?;
        if !header.flags.contains(BasicSecurityHeaderFlags::EXCHANGE_PKT) {
            return Err(invalid_field_err!("flags", "missing SEC_EXCHANGE_PKT", in: src));
        }

        let length: usize = cast_length!("length", src.read_u32(), in: src)?;
        let random_length = length
            .checked_sub(EXCHANGE_PADDING_SIZE)
            .ok_or_else(|| invalid_field_err!("length", "too small", in: src))?;

        ensure_size!(in: src, size: length);
        let encrypted_client_random = src.read_slice(random_length).to_vec();
        src.read_slice(EXCHANGE_PADDING_SIZE);

        Ok(Self {
            encrypted_client_random,
        })
    }
}

/// RSA public key of the server, as big-endian integers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ServerPublicKey {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl ServerPublicKey {
    fn new(modulus: Vec<u8>, exponent: Vec<u8>) -> Result<Self, SecurityError> {
        let key = Self { modulus, exponent };

        if BigUint::from_bytes_be(&key.modulus).bits() < MIN_MODULUS_BITS {
            return Err(SecurityError::InvalidCertificate("RSA modulus is too short"));
        }
        if BigUint::from_bytes_be(&key.exponent).bits() == 0 {
            return Err(SecurityError::InvalidCertificate("RSA public exponent is zero"));
        }

        Ok(key)
    }

    /// RSA operation of [MS-RDPBCGR] 5.3.4.1: little-endian, no padding.
    fn encrypt(&self, message: &[u8]) -> Vec<u8> {
        let modulus = BigUint::from_bytes_be(&self.modulus);
        let exponent = BigUint::from_bytes_be(&self.exponent);

        let mut encrypted = BigUint::from_bytes_le(message)
            .modpow(&exponent, &modulus)
            .to_bytes_le();
        encrypted.resize(self.modulus.len(), 0);
        encrypted
    }

    /// DER encoding of the key as a SubjectPublicKeyInfo of RFC 5280.
    fn to_subject_public_key_info(&self) -> Vec<u8> {
        // rsaEncryption (1.2.840.113549.1.1.1) with NULL parameters
        const RSA_ALGORITHM: [u8; 15] = [
            0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
        ];

        let mut integers = der_integer(&self.modulus);
        integers.extend_from_slice(&der_integer(&self.exponent));
        let rsa_public_key = der_tlv(0x30, &integers);

        // The first content byte of a BIT STRING counts its unused trailing bits.
        let mut bit_string_content = vec![0];
        bit_string_content.extend_from_slice(&rsa_public_key);
        let bit_string = der_tlv(0x03, &bit_string_content);

        let mut spki_content = RSA_ALGORITHM.to_vec();
        spki_content.extend_from_slice(&bit_string);
        der_tlv(0x30, &spki_content)
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];

    let length = content.len();
    if length < 0x80 {
        out.extend(u8::try_from(length));
    } else {
        let bytes = length.to_be_bytes();
        let significant: Vec<u8> = bytes.iter().copied().skip_while(|&byte| byte == 0).collect();
        out.extend(u8::try_from(significant.len()).map(|count| 0x80 | count));
        out.extend_from_slice(&significant);
    }

    out.extend_from_slice(content);
    out
}

fn der_integer(big_endian: &[u8]) -> Vec<u8> {
    let significant: Vec<u8> = big_endian.iter().copied().skip_while(|&byte| byte == 0).collect();

    let mut content = Vec::with_capacity(significant.len() + 1);
    if significant.first().is_none_or(|&byte| byte & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(&significant);

    der_tlv(0x02, &content)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize, what: &'static str) -> Result<&'a [u8], SecurityError> {
        if self.0.len() < count {
            return Err(SecurityError::InvalidCertificate(what));
        }

        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, SecurityError> {
        let bytes = self.take(2, what)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32, SecurityError> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn usize(&mut self, what: &'static str) -> Result<usize, SecurityError> {
        usize::try_from(self.u32(what)?).map_err(|_| SecurityError::InvalidCertificate(what))
    }

    fn remaining(&self) -> usize {
        self.0.len()
    }
}

fn reversed(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().rev().copied().collect()
}

/// Parses the server certificate of the Server Security Data ([MS-RDPBCGR] 2.2.1.4.3.1).
fn parse_server_certificate(certificate: &[u8]) -> Result<ServerPublicKey, SecurityError> {
    let mut reader = Reader(certificate);

    match reader.u32("certificate version")? & CERT_CHAIN_VERSION_MASK {
        CERT_CHAIN_VERSION_1 => parse_proprietary_certificate(certificate, reader),
        CERT_CHAIN_VERSION_2 => parse_x509_certificate_chain(reader),
        _ => Err(SecurityError::InvalidCertificate("unknown certificate version")),
    }
}

/// [MS-RDPBCGR] 2.2.1.4.3.1.1 Server Proprietary Certificate.
fn parse_proprietary_certificate(certificate: &[u8], mut reader: Reader<'_>) -> Result<ServerPublicKey, SecurityError> {
    if reader.u32("signature algorithm")? != SIGNATURE_ALGORITHM_RSA
        || reader.u32("key algorithm")? != KEY_EXCHANGE_ALGORITHM_RSA
    {
        return Err(SecurityError::InvalidCertificate("unknown algorithm"));
    }

    if reader.u16("public key blob type")? != BLOB_TYPE_RSA_KEY {
        return Err(SecurityError::InvalidCertificate("unexpected public key blob type"));
    }
    let key_blob_length = usize::from(reader.u16("public key blob length")?);
    let key_blob = reader.take(key_blob_length, "public key blob")?;

    let signed_length = certificate.len() - reader.remaining();

    if reader.u16("signature blob type")? != BLOB_TYPE_RSA_SIGNATURE {
        return Err(SecurityError::InvalidCertificate("unexpected signature blob type"));
    }
    let signature_length = usize::from(reader.u16("signature blob length")?);
    let signature = reader.take(signature_length, "signature blob")?;

    verify_proprietary_signature(&certificate[..signed_length], signature)?;

    let mut key = Reader(key_blob);
    if key.u32("RSA magic")? != RSA_MAGIC {
        return Err(SecurityError::InvalidCertificate("invalid RSA key magic"));
    }
    let key_length = key.usize("RSA key length")?;
    let bit_length = key.usize("RSA key bit length")?;
    let _data_length = key.u32("RSA data length")?;
    let exponent = key.u32("RSA public exponent")?;

    let modulus_length = bit_length / 8;
    if key_length != modulus_length + RSA_KEY_PADDING_SIZE {
        return Err(SecurityError::InvalidCertificate("inconsistent RSA key length"));
    }
    let modulus = key.take(modulus_length, "RSA modulus")?;

    ServerPublicKey::new(reversed(modulus), exponent.to_be_bytes().to_vec())
}

/// Verifies the signature of a proprietary certificate ([MS-RDPBCGR] 5.3.3.1.1).
fn verify_proprietary_signature(signed_data: &[u8], signature: &[u8]) -> Result<(), SecurityError> {
    let modulus = BigUint::from_bytes_le(&TERMINAL_SERVICES_MODULUS);
    let exponent = BigUint::from(TERMINAL_SERVICES_EXPONENT);

    let signature = signature
        .get(..TERMINAL_SERVICES_MODULUS.len())
        .ok_or(SecurityError::InvalidCertificateSignature)?;
    let signature = BigUint::from_bytes_le(signature);
    if signature >= modulus {
        return Err(SecurityError::InvalidCertificateSignature);
    }

    let mut block = signature.modpow(&exponent, &modulus).to_bytes_le();
    block.resize(TERMINAL_SERVICES_MODULUS.len(), 0);

    let padding_is_valid =
        block[16] == 0 && block[17..62].iter().all(|&byte| byte == 0xFF) && block[62] == 1 && block[63] == 0;

    // dwVersion is hashed as sent; some servers sign it without the "temporary certificate" bit.
    let mut version_without_flag = signed_data.to_vec();
    if let Some(version_high_byte) = version_without_flag.get_mut(3) {
        *version_high_byte &= 0x7F;
    }

    let hash_matches = [signed_data, &version_without_flag]
        .into_iter()
        .any(|signed| constant_time_eq(&block[..16], &md5_digest(&[signed])));

    if padding_is_valid && hash_matches {
        Ok(())
    } else {
        Err(SecurityError::InvalidCertificateSignature)
    }
}

/// [MS-RDPBCGR] 2.2.1.4.3.1.2 X.509 Certificate Chain: the key is the one of the last certificate.
fn parse_x509_certificate_chain(mut reader: Reader<'_>) -> Result<ServerPublicKey, SecurityError> {
    use x509_cert::der::Decode as _;

    let count = reader.usize("certificate count")?;
    if count == 0 || count > MAX_CERTIFICATE_COUNT {
        return Err(SecurityError::InvalidCertificate("invalid certificate count"));
    }

    let mut leaf: &[u8] = &[];
    for _ in 0..count {
        let length = reader.usize("certificate length")?;
        leaf = reader.take(length, "certificate")?;
    }

    let certificate = x509_cert::Certificate::from_der(leaf)
        .map_err(|_| SecurityError::InvalidCertificate("unparsable X.509 certificate"))?;
    let rsa_public_key = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();

    let (_, object) = der_parser::parse_der(rsa_public_key)
        .map_err(|_| SecurityError::InvalidCertificate("unparsable RSA public key"))?;
    let sequence = object
        .as_sequence()
        .map_err(|_| SecurityError::InvalidCertificate("unparsable RSA public key"))?;

    let [modulus, exponent] = sequence.as_slice() else {
        return Err(SecurityError::InvalidCertificate("unexpected RSA public key layout"));
    };
    let modulus = modulus
        .as_slice()
        .map_err(|_| SecurityError::InvalidCertificate("unparsable RSA modulus"))?;
    let exponent = exponent
        .as_slice()
        .map_err(|_| SecurityError::InvalidCertificate("unparsable RSA public exponent"))?;

    let modulus: Vec<u8> = modulus.iter().copied().skip_while(|&byte| byte == 0).collect();
    ServerPublicKey::new(modulus, exponent.to_vec())
}

/// What the server announced in its Server Security Data, once validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSecurity {
    method: EncryptionMethod,
    strength: KeyStrength,
    level: EncryptionLevel,
    server_random: [u8; RANDOM_SIZE],
    public_key: ServerPublicKey,
    public_key_info: Vec<u8>,
}

impl ServerSecurity {
    /// Validates the Server Security Data block of the MCS Connect Response.
    ///
    /// Returns `None` when the server selected no encryption. A proprietary certificate must be
    /// signed with the Terminal Services key.
    pub fn parse(data: &ServerSecurityData) -> Result<Option<Self>, SecurityError> {
        if data.encryption_method.is_empty() && data.encryption_level == EncryptionLevel::None {
            return Ok(None);
        }

        if data.encryption_level == EncryptionLevel::Fips {
            return Err(SecurityError::FipsNotSupported);
        }
        if data.encryption_method.is_empty() {
            return Err(SecurityError::UnsupportedEncryption(
                "the server selected an encryption level but no method",
            ));
        }
        let strength = KeyStrength::from_method(data.encryption_method)?;

        let server_random = data
            .server_random
            .ok_or(SecurityError::MissingServerData("the server random"))?;
        if data.server_cert.is_empty() {
            return Err(SecurityError::MissingServerData("the server certificate"));
        }

        let public_key = parse_server_certificate(&data.server_cert)?;
        let public_key_info = public_key.to_subject_public_key_info();

        Ok(Some(Self {
            method: data.encryption_method,
            strength,
            level: data.encryption_level,
            server_random,
            public_key,
            public_key_info,
        }))
    }

    /// The server RSA public key as a DER-encoded SubjectPublicKeyInfo (RFC 5280).
    ///
    /// This is the key the client encrypts its random with. The encoding is the same whatever the
    /// certificate type, so a hash of it is suitable to pin the server identity.
    pub fn public_key_info(&self) -> &[u8] {
        &self.public_key_info
    }

    /// What will be negotiated if the Security Exchange succeeds.
    pub fn info(&self) -> LegacySecurityInfo {
        LegacySecurityInfo {
            key_length_bits: self.strength.bits(),
            encryption_level: self.level,
        }
    }

    /// Performs the client side of the Security Exchange ([MS-RDPBCGR] 5.3.4.1 and 5.3.5.1).
    ///
    /// Returns the keys to protect the rest of the connection with, and the PDU to send to the
    /// server. That PDU is the only one that must not be protected with the returned context.
    pub fn exchange(
        &self,
        client_random: &[u8; RANDOM_SIZE],
    ) -> Result<(SecurityContext, SecurityExchangePdu), SecurityError> {
        let context = SecurityContext::new(self.method, self.level, client_random, &self.server_random)?;

        let pdu = SecurityExchangePdu {
            encrypted_client_random: self.public_key.encrypt(client_random),
        };

        Ok((context, pdu))
    }
}
