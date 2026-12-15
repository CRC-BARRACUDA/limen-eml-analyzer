//! What the module is expected to do, in the language of what it is for.
//!
//! A cdylib has no rlib for an integration test to link against, so these live
//! inside the crate: one file per part, and the fixtures they share here.

use crate::*;
use base64::engine::general_purpose::STANDARD;

mod auth;
mod copying;
mod custom;
mod facts;
mod hidden_names;
mod i18n;
mod indicators;
mod links;
mod lures;
mod outlook;
mod names;
mod pack;
mod parse;
mod report;
mod risk;
mod rules;
mod update;
mod views;

/// A message that should worry nobody: authenticated, plain text, no files.
pub const BENIGN: &str = "\
From: Anna <anna@example.org>\r
To: analyst@example.org\r
Subject: Lunch on Thursday\r
Authentication-Results: mx.example.org; spf=pass; dkim=pass; dmarc=pass\r
Content-Type: text/plain\r
\r
See you at one. The place on 5th.\r
";

/// Build a multipart message with one attachment, base64 as a real mail would
/// carry it. `name` is what the message *claims* the file is called.
pub fn with_attachment(name: &str, bytes: &[u8], auth: &str) -> String {
    format!(
        "From: Billing <billing@exarnple.com>\r\n\
         Reply-To: collector@evil.test\r\n\
         To: analyst@example.org\r\n\
         Subject: Invoice\r\n\
         Authentication-Results: mx.example.org; {auth}\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\
         \r\n\
         --B\r\n\
         Content-Type: text/plain\r\n\
         \r\n\
         Please see the attached.\r\n\
         --B\r\n\
         Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         \r\n\
         {}\r\n\
         --B--\r\n",
        STANDARD.encode(bytes)
    )
}

/// Write a message where the parser can read it. Named per test so two of them
/// running at once cannot collide.
pub fn eml_file(test: &str, content: &str) -> String {
    let dir = std::env::temp_dir().join("eml-analyzer-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{test}.eml"));
    std::fs::write(&path, content).unwrap();
    path.to_string_lossy().into_owned()
}

/// An analyzer that has already looked at `content` — the state every view
/// below the summary assumes.
pub fn scanned(test: &str, content: &str) -> EmlAnalyzer {
    let mut a = EmlAnalyzer::default();
    let path = eml_file(test, content);
    a.scan(&json!({ "file_path": path }), "en");
    a
}

/// The first four bytes of a zip, with the "encrypted" bit set in the general
/// purpose flags — which is all the parser looks at.
pub fn encrypted_zip() -> Vec<u8> {
    let mut b = vec![0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x01, 0x00];
    b.extend_from_slice(b"\x08\x00rest of an archive");
    b
}

/// Every `section.key` a catalog defines, in the form the module asks for.
pub fn catalog_keys(toml: &str) -> Vec<String> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in toml.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = format!("{name}.");
        } else if let Some((k, _)) = line.split_once('=') {
            out.push(format!("{section}{}", k.trim()));
        }
    }
    out
}

/// Text as a mail client that cannot say it in its charset writes it: every
/// letter outside ASCII as a numbered entity.
pub fn as_entities(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_ascii() { c.to_string() } else { format!("&#{};", c as u32) })
        .collect()
}

/// The "your mailbox is blocked" lure, as it arrives: sent from a real
/// mailbox somebody broke into — so SPF, DKIM and DMARC all pass — under the
/// name of the mail system, with one link to a page on free storage, the
/// recipient's own address in the subject, and the text spelled in entities so
/// that the markup never says the words.
pub fn mailbox_lure() -> String {
    let say = as_entities;
    format!(
        "Return-Path: <m.user@university.example>\r\n\
         Authentication-Results: mx1.oda.example.gov.ua;\tdkim=pass header.d=university.example header.s=dkim;\t\
         spf=pass (mx1: domain of m.user@university.example designates 192.0.2.10 as permitted sender) \
         smtp.mailfrom=m.user@university.example;\tdmarc=pass (policy=quarantine) header.from=university.example\r\n\
         X-Spam-Status: No, score=2.102 tagged_above=2 required=6.2 tests=[ALL_TRUSTED=-1, HTML_MESSAGE=0.001, \
         MIME_HTML_ONLY=0.1] autolearn=no\r\n\
         Reply-To: norep!y@zimbra.example\r\n\
         From: Z!mbra  Inc <m.user@university.example>\r\n\
         To: clerk@oda.example.gov.ua\r\n\
         Subject: clerk@oda.example.gov.ua  {subject}\r\n\
         Message-ID: <20261129153211.614A5F2D7DB0E0EB@university.example>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: text/html; charset=\"iso-8859-1\"\r\n\
         X-Spamd-Result: default: False [4.83 / 15.00];\tRBL_SPAMHAUS_CSS(2.00)[192.0.2.10:from];\t\
         HAS_GOOGLE_FIREBASE_URL(2.00)[];\tRECEIVED_SPAMHAUS_XBL(1.00)[198.51.100.7:received];\tMIME_HTML_ONLY(0.20)[]\r\n\
         \r\n\
         <HTML><HEAD><META name=GENERATOR content=\"MSHTML 11.00\"><STYLE>p {{ FONT-SIZE: small }}</STYLE></HEAD>\r\n\
         <body style=\"MARGIN: 0.5em\"><SPAN style=\"FONT-SIZE: small\">{attention}:&nbsp;clerk@oda.example.gov.ua&nbsp;</SPAN>\r\n\
         <BR><SPAN>Zimbra Webmail {blocks}</SPAN><BR>\r\n\
         <SPAN>{resolve}</SPAN><BR>\r\n\
         &lt;clerk@oda.example.gov.ua\r\n\
         <A href=\"https://firebasestorage.googleapis.com/v0/b/some-bucket.appspot.com/o/RT-2nd-CNFM-0001.html?alt=media&amp;token=0000\">\
         <FONT color=#ffffff>{button} &gt;</FONT></A><BR>\r\n\
         {regards}, &copy; 2026 Zimbra Inc.</body></HTML>\r\n",
        subject = "=?utf-8?B?0JLQuNC/0YDQsNCy0YLQtSDRhtGOINC/0YDQvtCx0LvQtdC80YMg0LfQsNGA0LDQtw==?=",
        attention = say("Увага"),
        blocks = say("блокує доставку нових електронних листів до вашої папки «Вхідні»."),
        resolve = say("Вирішіть цю проблему зараз, щоб усі листи, які очікують на доставку, потрапили до вашої папки."),
        button = say("Вирішити зараз"),
        regards = say("З повагою"),
    )
}
