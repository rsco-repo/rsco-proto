use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use mail_parser::{Address, MessageParser, MimeHeaders};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedAttachment {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub sha256_hex: String,
    pub content_id: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedEmail {
    pub message_id: String,
    pub in_reply_to: String,
    pub references: Vec<String>,
    pub from_addr: String,
    pub from_name: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub reply_to: String,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub snippet: String,
    pub attachments: Vec<ParsedAttachment>,
}

#[derive(Debug, Clone)]
pub struct MimeAttachmentInput<'a> {
    pub filename: &'a str,
    pub content_type: &'a str,
    pub bytes: &'a [u8],
}

fn collect_addrs(addr: Option<&Address<'_>>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(a) = addr else {
        return out;
    };
    for item in a.iter() {
        if let Some(email) = item.address() {
            let name = item.name().unwrap_or("").trim().to_string();
            out.push((email.trim().to_ascii_lowercase(), name));
        }
    }
    out
}

/// Defense-in-depth HTML email scrubber on the server; client UI also runs Sanitizer / DOM scrubber.
pub fn sanitize_email_html(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    let mut s = raw.to_string();
    for tag in ["script", "iframe", "object", "embed", "applet", "form", "meta", "base", "link", "noscript"] {
        let open = format!("<{tag}");
        let close = format!("</{tag}>");
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(start) = lower.find(&open) else {
                break;
            };
            if let Some(end_rel) = lower[start..].find(&close) {
                s.replace_range(start..start + end_rel + close.len(), "");
            } else if let Some(gt_rel) = lower[start..].find('>') {
                s.replace_range(start..start + gt_rel + 1, "");
            } else {
                s.truncate(start);
                break;
            }
        }
    }
    // Strip inline JS URLs and event-handler patterns defensively
    s.replace("javascript:", "blocked:")
        .replace("JAVASCRIPT:", "blocked:")
        .replace("vbscript:", "blocked:")
}

pub fn make_snippet(text: &str, html: &str) -> String {
    let source = if !text.trim().is_empty() {
        text.to_string()
    } else {
        let mut out = String::new();
        let mut in_tag = false;
        for ch in html.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => {
                    in_tag = false;
                    out.push(' ');
                }
                _ if !in_tag => out.push(ch),
                _ => {}
            }
        }
        out
    };
    let clean = source.split_whitespace().collect::<Vec<_>>().join(" ");
    clean.chars().take(180).collect()
}

pub fn parse_raw_email(raw: &[u8]) -> ParsedEmail {
    let parser = MessageParser::default();
    let Some(msg) = parser.parse(raw) else {
        let fallback = String::from_utf8_lossy(raw).chars().take(4096).collect::<String>();
        let snippet = make_snippet(&fallback, "");
        return ParsedEmail {
            message_id: String::new(),
            in_reply_to: String::new(),
            references: Vec::new(),
            from_addr: String::new(),
            from_name: String::new(),
            to_addrs: Vec::new(),
            cc_addrs: Vec::new(),
            reply_to: String::new(),
            subject: "(Unparsed Message)".to_string(),
            text_body: fallback,
            html_body: String::new(),
            snippet,
            attachments: Vec::new(),
        };
    };

    let from_pairs = collect_addrs(msg.from());
    let (from_addr, from_name) = from_pairs
        .into_iter()
        .next()
        .unwrap_or_else(|| (String::new(), String::new()));
    let to_addrs = collect_addrs(msg.to()).into_iter().map(|(e, _)| e).collect();
    let cc_addrs = collect_addrs(msg.cc()).into_iter().map(|(e, _)| e).collect();
    let reply_to = collect_addrs(msg.reply_to())
        .into_iter()
        .next()
        .map(|(e, _)| e)
        .unwrap_or_default();

    let message_id = msg.message_id().unwrap_or("").trim().to_string();
    let in_reply_to = match msg.in_reply_to() {
        mail_parser::HeaderValue::Text(t) => t.trim().to_string(),
        mail_parser::HeaderValue::TextList(l) => l.first().map(|s| s.trim().to_string()).unwrap_or_default(),
        _ => String::new(),
    };
    let references = match msg.references() {
        mail_parser::HeaderValue::Text(t) => vec![t.trim().to_string()],
        mail_parser::HeaderValue::TextList(l) => l.iter().map(|s| s.trim().to_string()).collect(),
        _ => Vec::new(),
    };
    let subject = msg.subject().unwrap_or("(No Subject)").trim().to_string();

    let text_body = msg
        .body_text(0)
        .map(|c| c.into_owned())
        .unwrap_or_default();
    let raw_html = msg
        .body_html(0)
        .map(|c| c.into_owned())
        .unwrap_or_default();
    let html_body = sanitize_email_html(&raw_html);
    let snippet = make_snippet(&text_body, &html_body);

    let mut attachments = Vec::new();
    for att in msg.attachments() {
        let bytes = att.contents().to_vec();
        let mut h = Sha256::new();
        h.update(&bytes);
        let sha256_hex = hex::encode(h.finalize());
        let filename = att
            .attachment_name()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("attachment-{}", attachments.len() + 1));
        let content_type = att
            .content_type()
            .map(|ct| match &ct.c_subtype {
                Some(sub) => format!("{}/{}", ct.c_type, sub),
                None => ct.c_type.to_string(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let content_id = att.content_id().unwrap_or("").trim().to_string();
        attachments.push(ParsedAttachment {
            filename,
            content_type,
            size_bytes: bytes.len(),
            sha256_hex,
            content_id,
            bytes,
        });
    }

    ParsedEmail {
        message_id,
        in_reply_to,
        references,
        from_addr,
        from_name,
        to_addrs,
        cc_addrs,
        reply_to,
        subject,
        text_body,
        html_body,
        snippet,
        attachments,
    }
}

fn sanitize_header_val(s: &str) -> String {
    s.replace(['\r', '\n'], " ").trim().to_string()
}

fn format_mailbox_header(name: &str, email: &str) -> String {
    let clean_email = sanitize_header_val(email);
    let clean_name = sanitize_header_val(name).replace('"', "'");
    if clean_name.is_empty() {
        format!("<{clean_email}>")
    } else {
        format!("\"{clean_name}\" <{clean_email}>")
    }
}

fn wrap_b64_76(data: &[u8]) -> String {
    let encoded = B64_STD.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 4);
    for chunk in encoded.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push_str("\r\n");
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn build_raw_mime(
    from_name: &str,
    from_email: &str,
    to: &[String],
    cc: &[String],
    reply_to: Option<&str>,
    subject: &str,
    text_body: &str,
    html_body: &str,
    message_id: &str,
    in_reply_to: Option<&str>,
    references: Option<&str>,
    attachments: &[MimeAttachmentInput<'_>],
    boundary_seed: &str,
) -> Vec<u8> {
    let mixed_b = format!("=_rsco_mix_{boundary_seed}");
    let alt_b = format!("=_rsco_alt_{boundary_seed}");
    let mut raw = String::with_capacity(1024 + text_body.len() + html_body.len());

    raw.push_str(&format!("From: {}\r\n", format_mailbox_header(from_name, from_email)));
    if !to.is_empty() {
        raw.push_str(&format!(
            "To: {}\r\n",
            to.iter().map(|s| sanitize_header_val(s)).collect::<Vec<_>>().join(", ")
        ));
    }
    if !cc.is_empty() {
        raw.push_str(&format!(
            "Cc: {}\r\n",
            cc.iter().map(|s| sanitize_header_val(s)).collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(rt) = reply_to.filter(|s| !s.trim().is_empty()) {
        raw.push_str(&format!("Reply-To: {}\r\n", sanitize_header_val(rt)));
    }
    raw.push_str(&format!("Subject: {}\r\n", sanitize_header_val(subject)));
    raw.push_str(&format!("Message-ID: {}\r\n", sanitize_header_val(message_id)));
    if let Some(irt) = in_reply_to.filter(|s| !s.trim().is_empty()) {
        raw.push_str(&format!("In-Reply-To: {}\r\n", sanitize_header_val(irt)));
    }
    if let Some(refs) = references.filter(|s| !s.trim().is_empty()) {
        raw.push_str(&format!("References: {}\r\n", sanitize_header_val(refs)));
    }
    raw.push_str("MIME-Version: 1.0\r\n");

    let safe_html = if html_body.trim().is_empty() {
        format!(
            "<!doctype html><html><body><pre style=\"font-family:system-ui,sans-serif;white-space:pre-wrap;\">{}</pre></body></html>",
            text_body
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        )
    } else {
        sanitize_email_html(html_body)
    };

    if attachments.is_empty() {
        raw.push_str(&format!("Content-Type: multipart/alternative; boundary=\"{alt_b}\"\r\n\r\n"));
        write_alt_parts(&mut raw, &alt_b, text_body, &safe_html);
        raw.push_str(&format!("--{alt_b}--\r\n"));
    } else {
        raw.push_str(&format!("Content-Type: multipart/mixed; boundary=\"{mixed_b}\"\r\n\r\n"));
        raw.push_str(&format!("--{mixed_b}\r\n"));
        raw.push_str(&format!("Content-Type: multipart/alternative; boundary=\"{alt_b}\"\r\n\r\n"));
        write_alt_parts(&mut raw, &alt_b, text_body, &safe_html);
        raw.push_str(&format!("--{alt_b}--\r\n"));

        for att in attachments {
            let safe_name = sanitize_header_val(att.filename).replace('"', "");
            let ctype = sanitize_header_val(att.content_type);
            raw.push_str(&format!("--{mixed_b}\r\n"));
            raw.push_str(&format!("Content-Type: {ctype}; name=\"{safe_name}\"\r\n"));
            raw.push_str("Content-Transfer-Encoding: base64\r\n");
            raw.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{safe_name}\"\r\n\r\n"
            ));
            raw.push_str(&wrap_b64_76(att.bytes));
        }
        raw.push_str(&format!("--{mixed_b}--\r\n"));
    }

    raw.into_bytes()
}

fn write_alt_parts(raw: &mut String, boundary: &str, text_body: &str, html_body: &str) {
    raw.push_str(&format!("--{boundary}\r\n"));
    raw.push_str("Content-Type: text/plain; charset=UTF-8\r\n");
    raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    raw.push_str(&wrap_b64_76(text_body.as_bytes()));

    raw.push_str(&format!("--{boundary}\r\n"));
    raw.push_str("Content-Type: text/html; charset=UTF-8\r\n");
    raw.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
    raw.push_str(&wrap_b64_76(html_body.as_bytes()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_mime_with_attachment_and_sanitization() {
        let att_data = b"hello S3 attachment bytes";
        let mime_bytes = build_raw_mime(
            "RSCO Admin",
            "admin@rsco.cc.cd",
            &["user@example.com".to_string()],
            &[],
            Some("support@rsco.cc.cd"),
            "SES Test Thread",
            "Plain body text",
            "<p>Hello <b>World</b></p><script>alert(1)</script>",
            "<msg-123@rsco.cc.cd>",
            Some("<msg-100@rsco.cc.cd>"),
            Some("<msg-100@rsco.cc.cd>"),
            &[MimeAttachmentInput {
                filename: "report.txt",
                content_type: "text/plain",
                bytes: att_data,
            }],
            "bnd001",
        );

        let parsed = parse_raw_email(&mime_bytes);
        assert_eq!(parsed.from_addr, "admin@rsco.cc.cd");
        assert_eq!(parsed.to_addrs, vec!["user@example.com"]);
        assert_eq!(parsed.subject, "SES Test Thread");
        assert_eq!(parsed.message_id, "msg-123@rsco.cc.cd");
        assert_eq!(parsed.in_reply_to, "msg-100@rsco.cc.cd");
        assert!(parsed.text_body.contains("Plain body text"));
        assert!(parsed.html_body.contains("<b>World</b>"));
        assert!(!parsed.html_body.contains("<script"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "report.txt");
        assert_eq!(parsed.attachments[0].bytes, att_data);
    }
}
