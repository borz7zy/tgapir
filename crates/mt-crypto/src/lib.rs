//! Cryptography for MTProto: AES-256-IGE/CTR with hardware or table backends, the
//! MTProto 2.0 message KDF, RSA_PAD (built-in and CDN keys), push payload decryption,
//! Diffie-Hellman checks, `pq` factorization and a buffered CSPRNG. All message
//! operations work in place.

#![cfg_attr(all(target_arch = "arm", feature = "neon-armv7"), feature(stdarch_arm_neon_intrinsics))]

pub mod aes;
#[cfg_attr(not(any(target_arch = "arm", feature = "table-aes")), allow(dead_code))]
mod aes_tt;
pub mod bitslice;
pub mod dh;
pub mod faketls;
pub mod mtproto;
pub mod pq;
pub mod push;
pub mod rand;
pub mod rsa;
pub mod srp;

pub use mtproto::{AuthKey, Side};

/// SHA-1 and SHA-256 re-exported for callers that hash protocol data.
pub use sha1::Sha1;
pub use sha2::{Digest, Sha256};
