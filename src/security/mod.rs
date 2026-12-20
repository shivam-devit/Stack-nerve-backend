//! Security primitives: randomness, hashing, password hashing, TOTP, secret encryption.
//! No I/O; no knowledge of users, organizations or HTTP.

pub mod keys;
pub mod password;
pub mod secret_box;
pub mod token;
pub mod totp;

#[derive(Debug, thiserror::Error)]
#[error("operating system random number generator failed")]
pub struct RandomError;
