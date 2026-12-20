use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeContext {
    pub ip: String,
    pub ip_hash: String,
    pub ip_prefix: String,
    pub country: String,
    pub asn: i64,
    pub colo: String,
    pub tls_meta: String,
    pub ua_summary: String,
    pub client_fp_hash: String,
    pub wire_fp_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub session_id: String,
    pub family_id: String,
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub fp_hash: String,
}

#[derive(Clone, Copy)]
pub struct AssetBundle {
    pub css_path: &'static str,
    pub js_path: &'static str,
    pub css_bytes: &'static [u8],
    pub js_bytes: &'static [u8],
    pub cls: fn(&str) -> &'static str,
}
