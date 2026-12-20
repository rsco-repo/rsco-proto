# rsco-proto

Open-source pure-Rust protocol crate powering **RSCO Cloud** (`wasm32-unknown-unknown` & native Linux/macOS):

- **`RBIN1` Encrypted Binary Wire Codec:** Length-free tag-encoded `BinVal` serialization with AES-256-GCM / ChaCha20-Poly1305 AEAD envelopes and deterministic jitter padding.
- **Pure-Rust AWS Signature V4 (`aws_sigv4`):** Zero-SDK request signing for Amazon SES v2, Amazon S3, and AWS Lambda.
- **RFC 5322 MIME Engine (`mime`):** Clean MIME builder/parser (`mail-parser`) with attachment SHA-256 hashing and server-side HTML email sanitization.
- **Typed Opcodes & Context DTOs:** Shared numeric `Opcode` registry and `EdgeContext` / `AuthSession` / `AssetBundle` primitives.

Licensed under Apache-2.0.
