//! 2FA: turning `account.password` and the user's password into `inputCheckPasswordSRP`.

use tl_types::api::{enums, types};

pub use mt_crypto::srp::SrpAnswer;

/// Why the SRP answer could not be computed.
#[derive(Debug)]
pub enum PasswordError {
    /// The account has no password set (`has_password` is false).
    NoPassword,
    /// The server asked for a KDF this client does not know (update the app).
    UnknownAlgo,
    /// Malformed answer or unsafe parameters (bad prime / g / srp_B).
    BadParams,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoPassword => "the account has no 2FA password",
            Self::UnknownAlgo => "unknown password KDF algorithm",
            Self::BadParams => "bad SRP parameters from the server",
        })
    }
}

impl std::error::Error for PasswordError {}

/// Compute `(srp_id, A, M1)` for `auth.checkPassword` from the answer of `account.getPassword`.
/// Takes ~100 000 PBKDF2-SHA512 rounds: call it off the UI thread.
pub fn srp_answer(pwd: &types::account::Password<'_>, password: &[u8]) -> Result<(i64, SrpAnswer), PasswordError> {
    let (Some(algo), Some(srp_b), Some(srp_id)) = (pwd.current_algo, pwd.srp_B, pwd.srp_id) else {
        return Err(PasswordError::NoPassword);
    };
    let enums::PasswordKdfAlgo::SHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow(a) =
        algo.get().map_err(|_| PasswordError::BadParams)?
    else {
        return Err(PasswordError::UnknownAlgo);
    };
    let ans = mt_crypto::srp::check_password(password, a.salt1.0, a.salt2.0, a.g, a.p.0, srp_b.0)
        .map_err(|_| PasswordError::BadParams)?;
    Ok((srp_id, ans))
}
