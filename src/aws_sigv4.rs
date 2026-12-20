use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct SignedAwsHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub content_sha256: String,
    pub security_token: Option<String>,
    pub signed_headers: String,
}

pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key len");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Howard Hinnant civil-from-days UTC formatter -> ("YYYYMMDD", "YYYYMMDDTHHMMSSZ").
pub fn format_amz_timestamps(unix_secs: i64) -> (String, String) {
    let secs = unix_secs.max(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (date_stamp, amz_date)
}

/// URI-encode per AWS SigV4 rules (RFC 3986 unreserved: A-Z a-z 0-9 - _ . ~; if `encode_slash`, `/` -> `%2F`).
pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for &b in input.as_bytes() {
        let is_unreserved =
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') || (!encode_slash && b == b'/');
        if is_unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn canonical_query(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (aws_uri_encode(k, true), aws_uri_encode(v, true)),
            None => (aws_uri_encode(part, true), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[allow(clippy::too_many_arguments)]
pub fn sign_aws_request(
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    method: &str,
    host: &str,
    raw_path: &str,
    raw_query: &str,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    unix_secs: i64,
) -> SignedAwsHeaders {
    let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
    let content_sha256 = sha256_hex_bytes(payload);

    let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
    hdrs.insert("host".to_string(), host.trim().to_ascii_lowercase());
    hdrs.insert("x-amz-content-sha256".to_string(), content_sha256.clone());
    hdrs.insert("x-amz-date".to_string(), amz_date.clone());
    if let Some(tok) = session_token.map(str::trim).filter(|s| !s.is_empty()) {
        hdrs.insert("x-amz-security-token".to_string(), tok.to_string());
    }
    for (k, v) in extra_headers {
        let lk = k.trim().to_ascii_lowercase();
        let trimmed_val = v.split_whitespace().collect::<Vec<_>>().join(" ");
        hdrs.insert(lk, trimmed_val);
    }

    let canonical_headers = hdrs
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let signed_headers = hdrs.keys().cloned().collect::<Vec<_>>().join(";");
    let canon_uri = if raw_path.is_empty() {
        "/".to_string()
    } else {
        aws_uri_encode(raw_path, false)
    };
    let canon_query = canonical_query(raw_query);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canon_uri,
        canon_query,
        canonical_headers,
        signed_headers,
        content_sha256
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex_bytes(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SignedAwsHeaders {
        authorization,
        amz_date,
        content_sha256,
        security_token: session_token.map(|s| s.to_string()),
        signed_headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_aws_timestamps_accurately() {
        // 2015-08-30T12:36:00Z
        let (ds, full) = format_amz_timestamps(1440938160);
        assert_eq!(ds, "20150830");
        assert_eq!(full, "20150830T123600Z");
    }

    #[test]
    fn sigv4_canonical_get_test_vector() {
        // Matches AWS SigV4 official IAM GET /?Action=ListUsers&Version=2010-05-08 vector structure
        let signed = sign_aws_request(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "iam",
            "GET",
            "iam.amazonaws.com",
            "/",
            "Action=ListUsers&Version=2010-05-08",
            &[("content-type", "application/x-www-form-urlencoded; charset=utf-8")],
            b"",
            1440938160,
        );
        assert_eq!(signed.amz_date, "20150830T123600Z");
        assert!(signed.authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request"));
        assert!(signed.signed_headers.contains("host"));
        assert!(signed.signed_headers.contains("x-amz-date"));
        assert!(signed.signed_headers.contains("x-amz-content-sha256"));
        assert_eq!(signed.content_sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
}
