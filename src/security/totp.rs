//! RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second step): Google Authenticator compatible.

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use qrcode::QrCode;
use qrcode::render::svg;
use sha1::Sha1;

use super::RandomError;
use super::token::random_bytes;

pub const STEP_SECONDS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Accepted clock drift in steps on each side of the current step.
pub const SKEW_STEPS: i64 = 1;
pub const SECRET_BYTES: usize = 20;
pub const ISSUER: &str = "StackNerve";

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, thiserror::Error)]
pub enum TotpError {
    #[error(transparent)]
    Random(#[from] RandomError),
    #[error("invalid TOTP key")]
    Key,
    #[error("QR code generation failed")]
    Qr,
}

pub fn generate_secret() -> Result<[u8; SECRET_BYTES], TotpError> {
    Ok(random_bytes::<SECRET_BYTES>()?)
}

pub fn step_at(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(STEP_SECONDS)
}

/// RFC 4226 HOTP value truncated to `digits`.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> Result<u32, TotpError> {
    let mut mac: HmacSha1 = HmacSha1::new_from_slice(secret).map_err(|_| TotpError::Key)?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset: usize = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary: u32 = (u32::from(digest[offset]) & 0x7f) << 24
        | u32::from(digest[offset + 1]) << 16
        | u32::from(digest[offset + 2]) << 8
        | u32::from(digest[offset + 3]);
    Ok(binary % 10u32.pow(digits))
}

/// Code for a specific step, zero-padded to 6 digits.
pub fn code_for_step(secret: &[u8], step: i64) -> Result<String, TotpError> {
    let counter: u64 = u64::try_from(step).map_err(|_| TotpError::Key)?;
    Ok(format!("{:06}", hotp(secret, counter, DIGITS)?))
}

/// Verify `code` at `unix_seconds` within ±[`SKEW_STEPS`]. Returns the matched step, which
/// the caller must record so the same step can never be accepted again (replay protection).
pub fn verify(secret: &[u8], code: &str, unix_seconds: i64) -> Result<Option<i64>, TotpError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let current: i64 = step_at(unix_seconds);
    let mut matched: Option<i64> = None;
    // Check every candidate (no early exit) to keep timing independent of which step matched.
    for step in (current - SKEW_STEPS)..=(current + SKEW_STEPS) {
        let candidate: String = code_for_step(secret, step)?;
        let equal: bool = candidate
            .bytes()
            .zip(code.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
        if equal && matched.is_none() {
            matched = Some(step);
        }
    }
    Ok(matched)
}

pub fn encode_secret(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

/// `otpauth://totp/StackNerve:<username>?secret=...&issuer=StackNerve&algorithm=SHA1&digits=6&period=30`
pub fn otpauth_uri(username: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        issuer = ISSUER,
        account = percent_encode(username),
        secret = encode_secret(secret),
    )
}

pub fn qr_svg(uri: &str) -> Result<String, TotpError> {
    let code: QrCode = QrCode::new(uri.as_bytes()).map_err(|_| TotpError::Qr)?;
    Ok(code
        .render::<svg::Color<'_>>()
        .min_dimensions(200, 200)
        .build())
}

fn percent_encode(value: &str) -> String {
    let mut out: String = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_test_vectors() {
        // RFC 6238 Appendix B (8 digits, SHA-1).
        for (time, expected) in [
            (59_i64, 94_287_082_u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
        ] {
            let step = u64::try_from(step_at(time)).unwrap();
            assert_eq!(hotp(RFC_SECRET, step, 8).unwrap(), expected, "t={time}");
        }
    }

    #[test]
    fn verifies_within_skew_and_returns_step() {
        let now = 1_700_000_000;
        let step = step_at(now);
        let code = code_for_step(RFC_SECRET, step).unwrap();
        assert_eq!(verify(RFC_SECRET, &code, now).unwrap(), Some(step));
        assert_eq!(verify(RFC_SECRET, &code, now + 30).unwrap(), Some(step));
        assert_eq!(verify(RFC_SECRET, &code, now - 30).unwrap(), Some(step));
        assert_eq!(verify(RFC_SECRET, &code, now + 90).unwrap(), None);
        assert_eq!(verify(RFC_SECRET, "12345", now).unwrap(), None);
        assert_eq!(verify(RFC_SECRET, "abcdef", now).unwrap(), None);
    }

    #[test]
    fn otpauth_uri_is_authenticator_compatible() {
        let uri = otpauth_uri("dev.one", RFC_SECRET);
        assert!(uri.starts_with("otpauth://totp/StackNerve:dev.one?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=StackNerve"));
        assert!(uri.ends_with("&algorithm=SHA1&digits=6&period=30"));
        let svg = qr_svg(&uri).unwrap();
        assert!(svg.starts_with("<?xml") && svg.contains("<svg"));
    }
}
