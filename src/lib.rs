pub mod aws_sigv4;
pub mod codec;
pub mod mime;
pub mod opcodes;
pub mod types;
pub mod wire;

pub use aws_sigv4::{sign_aws_request, SignedAwsHeaders};
pub use codec::{BinDec, BinEnc, BinVal, ProtoError};
pub use mime::{
    build_raw_mime, parse_raw_email, sanitize_email_html, MimeAttachmentInput, ParsedAttachment,
    ParsedEmail,
};
pub use opcodes::Opcode;
pub use types::{AssetBundle, AuthSession, EdgeContext};
pub use wire::{
    derive_wire_key, open_sealed_blob, open_wire_aes_gcm, open_wire_chacha, seal_blob,
    seal_wire_aes_gcm, seal_wire_chacha, WireHeader, WIRE_MAGIC,
};
