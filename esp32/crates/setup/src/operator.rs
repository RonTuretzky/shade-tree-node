//! Whether the stored operator authorization is this board's: the `operator_sig` setting must
//! be an EIP-191 signature, by the stored `operator` address, of the message the authorize
//! step signs (`shadenode::heartbeat::operator_auth_message`) for THIS board's onion. The
//! firmware checks it once at boot (never on the console thread) and shows the result in the
//! console's `status`; the bench tool requires `ok`.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use shadenode::chain::keccak256;

/// The result of [`check`], as `status` prints it (`operator_sig=ok|bad|none`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigCheck {
    /// Neither `operator` nor `operator_sig` is stored.
    None,
    /// The signature recovers the stored operator for this onion.
    Ok,
    /// Anything else: one without the other, a malformed signature, another signer, or a
    /// signature for another onion.
    Bad,
}

impl SigCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            SigCheck::None => "none",
            SigCheck::Ok => "ok",
            SigCheck::Bad => "bad",
        }
    }
}

/// Check the stored authorization against this board's `onion`.
pub fn check(onion: &str, operator: Option<&str>, signature: Option<&str>) -> SigCheck {
    let (operator, signature) = match (operator, signature) {
        (None, None) => return SigCheck::None,
        (Some(o), Some(s)) => (o.trim(), s.trim()),
        _ => return SigCheck::Bad,
    };
    match recover(onion, operator, signature) {
        Some(signer) if signer.eq_ignore_ascii_case(operator.trim_start_matches("0x")) => {
            SigCheck::Ok
        }
        _ => SigCheck::Bad,
    }
}

/// The address (40 lower-case hex digits) that signed `signature` over the authorization of
/// `onion` by `operator`, or `None` if the signature is malformed.
fn recover(onion: &str, operator: &str, signature: &str) -> Option<String> {
    let hex = signature.strip_prefix("0x").unwrap_or(signature);
    if hex.len() != 130 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Vec<u8> = (0..65)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
        .collect::<Option<_>>()?;
    let v = match bytes[64] {
        27 | 28 => bytes[64] - 27,
        0 | 1 => bytes[64],
        _ => return None,
    };
    let message = shadenode::heartbeat::operator_auth_message(onion, operator);
    let mut prefixed = format!("\x19Ethereum Signed Message:\n{}", message.len()).into_bytes();
    prefixed.extend_from_slice(message.as_bytes());
    let signature = Signature::from_slice(&bytes[..64]).ok()?;
    let key = VerifyingKey::recover_from_prehash(
        &keccak256(&prefixed),
        &signature,
        RecoveryId::from_byte(v)?,
    )
    .ok()?;
    let point = key.to_encoded_point(false);
    let address = &keccak256(&point.as_bytes()[1..])[12..];
    Some(address.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadenode::chain::Wallet;

    #[test]
    fn the_stored_authorization_is_checked_against_this_onion() {
        let wallet = Wallet::from_secret(&[7u8; 32]).unwrap();
        let other = Wallet::from_secret(&[8u8; 32]).unwrap();
        let onion = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcd.onion";
        let operator = wallet.address_hex();
        let sig = wallet.operator_signature(onion).unwrap();
        assert_eq!(check(onion, Some(&operator), Some(&sig)), SigCheck::Ok);
        // Checksummed operator and surrounding spaces as the console may store them.
        let upper = format!(
            "0x{}",
            operator.trim_start_matches("0x").to_ascii_uppercase()
        );
        assert_eq!(
            check(onion, Some(&upper), Some(&format!(" {sig} "))),
            SigCheck::Ok
        );
        // Another onion, another operator, another signer, malformed, one without the other.
        assert_eq!(check("x.onion", Some(&operator), Some(&sig)), SigCheck::Bad);
        assert_eq!(
            check(onion, Some(&other.address_hex()), Some(&sig)),
            SigCheck::Bad
        );
        let foreign = other.operator_signature(onion).unwrap();
        assert_eq!(check(onion, Some(&operator), Some(&foreign)), SigCheck::Bad);
        assert_eq!(check(onion, Some(&operator), Some("0x1234")), SigCheck::Bad);
        let mut broken = sig.clone();
        broken.replace_range(sig.len() - 2.., "1f");
        assert_eq!(check(onion, Some(&operator), Some(&broken)), SigCheck::Bad);
        assert_eq!(check(onion, Some(&operator), None), SigCheck::Bad);
        assert_eq!(check(onion, None, Some(&sig)), SigCheck::Bad);
        assert_eq!(check(onion, None, None), SigCheck::None);
    }
}
