//! Algorithmic checksum validators and Shannon entropy calculation.
//!
//! Used to eliminate false positives on structured PII (credit cards, IBANs,
//! Turkish TCKN / VKN) and to detect unknown high-entropy secrets.

/// Validates a credit card number using the Luhn (mod-10) algorithm.
///
/// Accepts digits with optional spaces or hyphens. Rejects numbers shorter than
/// 13 digits or longer than 19 digits, as well as all-identical digit strings.
pub fn is_valid_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for &digit in digits.iter().rev() {
        let mut val = digit;
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

/// Validates an International Bank Account Number (IBAN) using ISO 13616 MOD-97.
///
/// Spaces and hyphens are ignored. Returns `true` iff the length is between 15
/// and 34 alphanumeric characters, starts with two ASCII letters and two check
/// digits, and satisfies `iban_int mod 97 == 1`.
pub fn is_valid_iban(raw: &str) -> bool {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if !(15..=34).contains(&cleaned.len()) {
        return false;
    }

    let bytes = cleaned.as_bytes();
    if !bytes[0].is_ascii_uppercase()
        || !bytes[1].is_ascii_uppercase()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }

    if !bytes[4..].iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }

    // Rearrange: move the first 4 characters to the end and compute mod 97 iteratively.
    let rearranged = cleaned[4..].bytes().chain(cleaned[..4].bytes());
    let mut remainder: u32 = 0;

    for b in rearranged {
        if b.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(b - b'0')) % 97;
        } else {
            // A = 10, B = 11, ..., Z = 35
            let val = u32::from(b - b'A' + 10);
            remainder = (remainder * 100 + val) % 97;
        }
    }

    remainder == 1
}

/// Validates a Turkish Republic Identity Number (T.C. Kimlik Numarası / TCKN).
///
/// Rules:
/// - Exactly 11 digits, first digit cannot be `0`.
/// - 10th digit = `((sum of odd-positioned digits 1,3,5,7,9) * 7 - (sum of even-positioned digits 2,4,6,8)) mod 10`
/// - 11th digit = `(sum of first 10 digits) mod 10`
pub fn is_valid_tckn(raw: &str) -> bool {
    let digits: Vec<i32> = raw
        .chars()
        .filter_map(|c| c.to_digit(10).map(|d| d as i32))
        .collect();
    if digits.len() != 11 || digits[0] == 0 {
        return false;
    }

    let odd_sum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8];
    let even_sum = digits[1] + digits[3] + digits[5] + digits[7];

    let d10 = ((odd_sum * 7) - even_sum).rem_euclid(10);
    if d10 != digits[9] {
        return false;
    }

    let d11 = digits[..10].iter().sum::<i32>().rem_euclid(10);
    d11 == digits[10]
}

/// Validates a Turkish Tax Identification Number (Vergi Kimlik Numarası / VKN).
///
/// Standard 10-digit checksum defined by the Turkish Revenue Administration (GİB).
pub fn is_valid_vkn(raw: &str) -> bool {
    let digits: Vec<u32> = raw.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 10 {
        return false;
    }

    let mut total = 0u32;
    for (i, &d) in digits.iter().take(9).enumerate() {
        let tmp = (d + (9 - i as u32)) % 10;
        let power = 1u32 << (9 - i); // 2^(9 - i)
        let mut prod = (tmp * power) % 9;
        if tmp != 0 && prod == 0 {
            prod = 9;
        }
        total += prod;
    }

    let check = (10 - (total % 10)) % 10;
    check == digits[9]
}

/// Computes the Shannon entropy (in bits per character) of a string.
pub fn shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    let bytes = input.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }

    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Returns `true` if a candidate secret looks like an obvious placeholder,
/// dummy test string, or non-secret token.
pub fn is_likely_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const PLACEHOLDER_TOKENS: &[&str] = &[
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "your_api_key",
        "your-api-key",
        "your_secret",
        "your_token",
        "replace_me",
        "dummy",
        "fake_key",
        "test_key",
        "sample",
        "xxxxxxxx",
        "00000000",
        "12345678",
        "abcdefgh",
    ];

    PLACEHOLDER_TOKENS.iter().any(|tok| lower.contains(tok))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_luhn() {
        assert!(is_valid_luhn("4532-0151-1283-0366")); // leakguard:ignore
        assert!(!is_valid_luhn("4532-0151-1283-0367"));
        assert!(!is_valid_luhn("0000000000000000"));
        assert!(!is_valid_luhn("12345"));
    }

    #[test]
    fn test_iban() {
        assert!(is_valid_iban("TR33 0006 1005 1978 6457 8413 26")); // leakguard:ignore
        assert!(is_valid_iban("DE89370400440532013000")); // leakguard:ignore
        assert!(!is_valid_iban("TR33 0006 1005 1978 6457 8413 27"));
        assert!(!is_valid_iban("XX00INVALID"));
    }

    #[test]
    fn test_tckn() {
        assert!(is_valid_tckn("10000000146"));
        assert!(!is_valid_tckn("10000000147"));
        assert!(!is_valid_tckn("01234567890"));
    }

    #[test]
    fn test_vkn() {
        assert!(is_valid_vkn("1234567890"));
        assert!(!is_valid_vkn("1234567891"));
        assert!(!is_valid_vkn("12345"));
    }

    #[test]
    fn test_shannon_entropy() {
        assert!(shannon_entropy("aaaaaaaaaaaaaaaaaaaa") < 0.1);
        assert!(shannon_entropy("aB9$kL2mP8qR4vW7xZ1nC6yT") > 4.2);
    }
}
