//! OTP key URI parsing and HOTP/TOTP code generation.
//!
//! Mirrors the `pass-otp` extension (v1.2.0): same URI grammar, same validation
//! messages, same "token line" detection in a passfile. No I/O lives here.

use std::sync::LazyLock;

use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;

/// pass-otp version this implementation tracks (`pass otp version`).
pub const EXTENSION_VERSION: &str = "1.2.0";

/// Same pattern as pass-otp's `otp_parse_uri`, so group numbers line up.
static URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^otpauth://(totp|hotp)(/(([^:?]+)?(:([^:?]*))?)(:([0-9]+))?)?\?(.+)$").unwrap()
});

/// A line holding a token: `otpauth://…`, optionally after an `otp:` or `otpauth:` key.
static TOKEN_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^((?i:otp(?:auth)?):\s*)?(otpauth://.*)$").unwrap());

static COUNTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*[?&]counter=)[0-9]+(.*)$").unwrap());

static BASE32_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z2-7 ]+=*$").unwrap());

/// Characters kept as-is by pass-otp's `urlencode`: `[a-zA-Z0-9.~_-]`.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'.').remove(b'~').remove(b'_').remove(b'-');

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Totp,
    Hotp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug)]
pub struct OtpUri {
    /// The URI exactly as stored.
    pub uri: String,
    pub kind: Kind,
    pub issuer: Option<String>,
    pub account: String,
    pub secret: String,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    /// Present (and required) for HOTP.
    pub counter: Option<u64>,
}

impl OtpUri {
    /// Default pass-name for this token: `issuer/account`, or just `account`.
    pub fn default_name(&self) -> String {
        match &self.issuer {
            Some(i) => format!("{}/{}", i, self.account),
            None => self.account.clone(),
        }
    }

    /// Generate the code for a moving factor (HOTP counter or TOTP time step).
    pub fn generate(&self, counter: u64) -> Result<String> {
        let Some(key) = base32_decode(&self.secret) else {
            bail!("secret is not base32");
        };
        hotp(&key, counter, self.digits, self.algorithm)
    }

    /// TOTP time step for a Unix timestamp.
    pub fn time_step(&self, unix_secs: u64) -> u64 {
        unix_secs / self.period
    }
}

/// Parse and validate an `otpauth://` key URI.
pub fn parse(uri: &str) -> Result<OtpUri> {
    let Some(c) = URI_RE.captures(uri) else {
        bail!("Cannot parse OTP key URI");
    };
    let group = |i| c.get(i).map_or("", |m| m.as_str());

    let kind = if group(1) == "totp" { Kind::Totp } else { Kind::Hotp };

    // `issuer:account` label, or a bare `account`.
    let (mut issuer, account) = match urldecode(group(6)) {
        a if a.is_empty() => (String::new(), urldecode(group(4))),
        a => (urldecode(group(4)), a),
    };
    if account.is_empty() {
        bail!("Invalid key URI (missing accountname)");
    }

    let (mut secret, mut digits, mut algorithm, mut period, mut counter) =
        (String::new(), "", "", "", "");
    for param in group(9).split('&') {
        let Some((key, value)) = param.split_once('=') else { continue };
        if key.is_empty() || value.is_empty() {
            continue;
        }
        match key {
            "secret" => secret = urldecode(value),
            "digits" => digits = value,
            "algorithm" => algorithm = value,
            "period" => period = value,
            "counter" => counter = value,
            // '+' is a space in a query string
            "issuer" => issuer = urldecode(&value.replace('+', " ")),
            _ => {}
        }
    }

    if secret.is_empty() {
        bail!("Invalid key URI (missing secret)");
    }
    if !BASE32_RE.is_match(&secret) {
        bail!("Invalid key URI (secret is not base32)");
    }

    let counter = match kind {
        Kind::Hotp => match counter.parse::<u64>() {
            Ok(n) if counter.bytes().all(|b| b.is_ascii_digit()) => Some(n),
            _ => bail!("Invalid key URI (missing counter)"),
        },
        Kind::Totp => None,
    };

    let digits = match positive(digits) {
        Some(n) => u32::try_from(n).unwrap_or(u32::MAX),
        None if digits.is_empty() => 6,
        None => bail!("Invalid key URI (digits must be a positive number)"),
    };
    let period = match positive(period) {
        Some(n) => n,
        None if period.is_empty() => 30,
        None => bail!("Invalid key URI (period must be a positive number)"),
    };
    let algorithm = match algorithm.to_ascii_uppercase().as_str() {
        "" | "SHA1" => Algorithm::Sha1,
        "SHA256" => Algorithm::Sha256,
        "SHA512" => Algorithm::Sha512,
        _ => bail!("Invalid key URI (algorithm must be SHA1, SHA256 or SHA512)"),
    };

    Ok(OtpUri {
        uri: c[0].to_string(),
        kind,
        issuer: (!issuer.is_empty()).then_some(issuer),
        account,
        secret,
        algorithm,
        digits,
        period,
        counter,
    })
}

/// `^[1-9][0-9]*$` as a number; huge values saturate.
fn positive(s: &str) -> Option<u64> {
    let ok = s.starts_with(|c: char| ('1'..='9').contains(&c)) && s.bytes().all(|b| b.is_ascii_digit());
    ok.then(|| s.parse().unwrap_or(u64::MAX))
}

/// Build a TOTP URI from a bare secret (`pass otp insert --secret`).
/// Whitespace is dropped, the secret upper-cased and its base32 padding cut.
pub fn secret_uri(secret: &str, issuer: Option<&str>, account: Option<&str>) -> String {
    let mut secret: String = secret.chars().filter(|c| !c.is_whitespace()).collect();
    secret.make_ascii_uppercase();
    if let Some(i) = secret.find('=') {
        secret.truncate(i);
    }
    let enc = |s: &str| utf8_percent_encode(s, URI_COMPONENT).to_string();
    let issuer = issuer.filter(|s| !s.is_empty()).map(enc);
    let account = account.filter(|s| !s.is_empty()).map(enc);
    let label = match (&issuer, &account) {
        (Some(i), Some(a)) => format!("{i}:{a}"),
        (Some(x), None) | (None, Some(x)) => x.clone(),
        (None, None) => String::new(),
    };
    let mut uri = format!("otpauth://totp/{label}?secret={secret}");
    if let Some(i) = issuer {
        uri.push_str("&issuer=");
        uri.push_str(&i);
    }
    uri
}

/// Decode `%XX` only: `+` is kept, an invalid `%` is left untouched.
fn urldecode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// If `line` holds a token, return its key prefix (possibly empty) and the URI.
pub fn token_line(line: &str) -> Option<(&str, &str)> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let c = TOKEN_LINE_RE.captures(line)?;
    let prefix = c.get(1).map_or("", |m| m.as_str());
    Some((prefix, c.get(2)?.as_str()))
}

/// The URI on the first token line of a passfile.
pub fn find_uri(contents: &str) -> Option<&str> {
    contents.lines().find_map(|l| token_line(l).map(|(_, uri)| uri))
}

/// Replace the first token line (keeping its key prefix), or append `uri` when
/// there is none. Other lines are kept verbatim. Returns the content to encrypt.
pub fn replace_uri(contents: &str, uri: &str) -> String {
    let mut found = false;
    let mut lines: Vec<String> = contents
        .trim_end_matches('\n')
        .split('\n')
        .map(|line| match token_line(line) {
            Some((prefix, _)) if !found => {
                found = true;
                format!("{prefix}{uri}")
            }
            _ => line.to_string(),
        })
        .collect();
    if !found {
        lines.push(uri.to_string());
    }
    lines.join("\n") + "\n"
}

/// Set the `counter=` parameter of a HOTP URI.
pub fn with_counter(uri: &str, counter: u64) -> String {
    COUNTER_RE
        .replace(uri, |c: &regex::Captures| format!("{}{}{}", &c[1], counter, &c[2]))
        .into_owned()
}

/// RFC 4648 base32 decode; case-insensitive, ignores whitespace and padding.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buf = ((buf << 5) | v) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// RFC 4226 HOTP (dynamic truncation), with the RFC 6238 hash variants.
pub fn hotp(key: &[u8], counter: u64, digits: u32, algorithm: Algorithm) -> Result<String> {
    if !(1..=10).contains(&digits) {
        bail!("unsupported number of digits: {digits} (1 to 10)");
    }
    let msg = counter.to_be_bytes();
    macro_rules! mac {
        ($d:ty) => {{
            let mut m = <Hmac<$d> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }};
    }
    let h = match algorithm {
        Algorithm::Sha1 => mac!(sha1::Sha1),
        Algorithm::Sha256 => mac!(sha2::Sha256),
        Algorithm::Sha512 => mac!(sha2::Sha512),
    };
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[off], h[off + 1], h[off + 2], h[off + 3]]) & 0x7fff_ffff;
    let code = u64::from(bin) % 10u64.pow(digits);
    Ok(format!("{:0width$}", code, width = digits as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED20: &[u8] = b"12345678901234567890";
    const SEED32: &[u8] = b"12345678901234567890123456789012";
    const SEED64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc4226_hotp_vectors() {
        let want = [
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(SEED20, i as u64, 6, Algorithm::Sha1).unwrap(), *w, "counter {i}");
        }
    }

    #[test]
    fn rfc6238_totp_vectors() {
        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, s1, s256, s512) in cases {
            let step = t / 30;
            assert_eq!(hotp(SEED20, step, 8, Algorithm::Sha1).unwrap(), s1, "SHA1 T={t}");
            assert_eq!(hotp(SEED32, step, 8, Algorithm::Sha256).unwrap(), s256, "SHA256 T={t}");
            assert_eq!(hotp(SEED64, step, 8, Algorithm::Sha512).unwrap(), s512, "SHA512 T={t}");
        }
    }

    #[test]
    fn hotp_rejects_bad_digits() {
        assert!(hotp(SEED20, 0, 0, Algorithm::Sha1).is_err());
        assert!(hotp(SEED20, 0, 11, Algorithm::Sha1).is_err());
        assert_eq!(hotp(SEED20, 0, 10, Algorithm::Sha1).unwrap().len(), 10);
    }

    #[test]
    fn rfc4648_base32_vectors() {
        let cases = [
            ("", ""), ("MY======", "f"), ("MZXQ====", "fo"), ("MZXW6===", "foo"),
            ("MZXW6YQ=", "foob"), ("MZXW6YTB", "fooba"), ("MZXW6YTBOI======", "foobar"),
        ];
        for (enc, dec) in cases {
            assert_eq!(base32_decode(enc).unwrap(), dec.as_bytes(), "{enc}");
        }
    }

    #[test]
    fn base32_lenient_on_case_spaces_padding() {
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
        assert!(base32_decode("MZXW1").is_none());
    }

    /// Cross-checked with Python: hmac/hashlib/base64 on the same inputs.
    #[test]
    fn totp_from_uri_matches_independent_oracle() {
        let otp = parse("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example").unwrap();
        assert_eq!(otp.generate(otp.time_step(1_700_000_000)).unwrap(), "324550");
        let otp = parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60").unwrap();
        assert_eq!(otp.generate(otp.time_step(1_700_000_000)).unwrap(), "71205722");
    }

    #[test]
    fn parse_full_uri() {
        let o = parse("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME+Co&algorithm=sha256&digits=8&period=60").unwrap();
        assert_eq!(o.kind, Kind::Totp);
        assert_eq!(o.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(o.account, "john.doe@email.com");
        assert_eq!(o.algorithm, Algorithm::Sha256);
        assert_eq!((o.digits, o.period, o.counter), (8, 60, None));
        assert_eq!(o.default_name(), "ACME Co/john.doe@email.com");
    }

    #[test]
    fn parse_defaults_and_bare_account() {
        let o = parse("otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(o.issuer, None);
        assert_eq!(o.account, "alice");
        assert_eq!((o.algorithm, o.digits, o.period), (Algorithm::Sha1, 6, 30));
        assert_eq!(o.default_name(), "alice");
    }

    #[test]
    fn parse_issuer_param_overrides_label() {
        let o = parse("otpauth://totp/Old:bob?secret=JBSWY3DPEHPK3PXP&issuer=New").unwrap();
        assert_eq!(o.issuer.as_deref(), Some("New"));
    }

    #[test]
    fn parse_hotp_counter() {
        let o = parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=007").unwrap();
        assert_eq!((o.kind, o.counter), (Kind::Hotp, Some(7)));
        assert_eq!(
            parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").unwrap_err().to_string(),
            "Invalid key URI (missing counter)"
        );
        assert!(parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=-1").is_err());
    }

    #[test]
    fn parse_errors_match_pass_otp() {
        let err = |u: &str| parse(u).unwrap_err().to_string();
        assert_eq!(err("https://example.com"), "Cannot parse OTP key URI");
        assert_eq!(err("otpauth://totp/x"), "Cannot parse OTP key URI");
        assert_eq!(err("otpauth://totp/?secret=JBSWY3DPEHPK3PXP"), "Invalid key URI (missing accountname)");
        assert_eq!(err("otpauth://totp/x?issuer=a"), "Invalid key URI (missing secret)");
        assert_eq!(err("otpauth://totp/x?secret=abc1"), "Invalid key URI (secret is not base32)");
        assert_eq!(err("otpauth://totp/x?secret=JBSW&digits=0"), "Invalid key URI (digits must be a positive number)");
        assert_eq!(err("otpauth://totp/x?secret=JBSW&period=x"), "Invalid key URI (period must be a positive number)");
        assert_eq!(err("otpauth://totp/x?secret=JBSW&algorithm=MD5"), "Invalid key URI (algorithm must be SHA1, SHA256 or SHA512)");
    }

    #[test]
    fn parse_accepts_label_port_and_unknown_params() {
        let o = parse("otpauth://totp/Iss:acct:123?secret=JBSW&foo=bar&image=x").unwrap();
        assert_eq!(o.issuer.as_deref(), Some("Iss"));
        assert_eq!(o.account, "acct");
    }

    #[test]
    fn parse_padded_lowercase_secret() {
        let o = parse("otpauth://totp/x?secret=jbswy3dpehpk3pxp====").unwrap();
        assert!(o.generate(0).is_ok());
    }

    #[test]
    fn secret_uri_builds_and_normalizes() {
        assert_eq!(
            secret_uri("jbsw y3dp ehpk 3pxp==", Some("ACME Co"), Some("me@x.com")),
            "otpauth://totp/ACME%20Co:me%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co"
        );
        assert_eq!(secret_uri("JBSW", None, Some("bob")), "otpauth://totp/bob?secret=JBSW");
        let o = parse(&secret_uri("JBSW", Some("Iss"), None)).unwrap();
        assert_eq!(o.default_name(), "Iss/Iss");
    }

    #[test]
    fn token_line_variants() {
        let uri = "otpauth://totp/x?secret=JBSW";
        assert_eq!(token_line(uri), Some(("", uri)));
        assert_eq!(token_line(&format!("otp: {uri}")), Some(("otp: ", uri)));
        assert_eq!(token_line(&format!("OTPAuth:{uri}\r")), Some(("OTPAuth:", uri)));
        assert_eq!(token_line(&format!("totp: {uri}")), None);
        assert_eq!(token_line(&format!(" {uri}")), None);
    }

    #[test]
    fn find_uri_skips_other_lines() {
        let c = "hunter2\nuser: bob\notp: otpauth://totp/a?secret=JBSW\notpauth://totp/b?secret=JBSW\n";
        assert_eq!(find_uri(c), Some("otpauth://totp/a?secret=JBSW"));
        assert_eq!(find_uri("hunter2\n"), None);
    }

    #[test]
    fn replace_uri_keeps_other_lines_and_prefix() {
        let c = "hunter2\n\notp: otpauth://totp/a?secret=AAAA\nurl: x\n";
        assert_eq!(
            replace_uri(c, "otpauth://totp/b?secret=BBBB"),
            "hunter2\n\notp: otpauth://totp/b?secret=BBBB\nurl: x\n"
        );
    }

    #[test]
    fn replace_uri_appends_when_missing() {
        assert_eq!(replace_uri("hunter2\nuser: bob\n\n", "U"), "hunter2\nuser: bob\nU\n");
        assert_eq!(replace_uri("", "U"), "\nU\n");
    }

    #[test]
    fn with_counter_replaces_value() {
        assert_eq!(
            with_counter("otpauth://hotp/x?secret=JBSW&counter=09&digits=6", 10),
            "otpauth://hotp/x?secret=JBSW&counter=10&digits=6"
        );
        assert_eq!(with_counter("otpauth://hotp/x?counter=1&secret=JBSW", 2), "otpauth://hotp/x?counter=2&secret=JBSW");
    }
}
