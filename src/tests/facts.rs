//! The facts of a message: what is read out of it before any rule has a say.

use super::*;
use crate::facts::{self, Facts};

fn facts_of(content: &str) -> Facts {
    let mail = mailparse::parse_mail(content.as_bytes()).expect("a message");
    facts::gather(&mail)
}

#[test]
fn an_address_header_is_taken_apart() {
    let m = facts::mailbox("\"Z!mbra  Inc\" <M.User@University.Example>");
    assert_eq!(m.name, "Z!mbra  Inc");
    assert_eq!(m.address, "m.user@university.example");
    assert_eq!(m.local, "m.user");
    assert_eq!(m.domain, "university.example");

    let bare = facts::mailbox("norep!y@zimbra.example");
    assert_eq!((bare.name.as_str(), bare.domain.as_str()), ("", "zimbra.example"));
    assert_eq!(facts::mailbox("").address, "");
    assert!(facts::mailbox("cert.gov.ua@notify-secure.example").local_has_domain);
    assert!(!m.local_has_domain);
}

#[test]
fn the_lure_is_read_as_what_it_is() {
    let f = facts_of(&mailbox_lure());

    // Who it says it is, and where an answer would go.
    assert_eq!(f.headers.from.name, "Z!mbra  Inc");
    assert_eq!(f.headers.from.domain, "university.example");
    assert_eq!(f.headers.reply_to.address, "norep!y@zimbra.example");
    assert_eq!(f.headers.to.address, "clerk@oda.example.gov.ua");
    assert!(f.headers.subject.starts_with("clerk@oda.example.gov.ua"));

    // The sender's own server vouched for it: a hijacked mailbox, not a forgery.
    assert_eq!((f.auth.spf.as_str(), f.auth.dkim.as_str(), f.auth.dmarc.as_str()), ("pass", "pass", "pass"));

    // What the receiving server's filter had already noticed.
    assert!(f.filters.symbols.contains(&"RBL_SPAMHAUS_CSS".to_string()), "{:?}", f.filters.symbols);
    assert!(f.filters.symbols.contains(&"HAS_GOOGLE_FIREBASE_URL".to_string()));
    assert!(f.filters.symbols.contains(&"MIME_HTML_ONLY".to_string()));

    // The words, which the message spells as numbered entities so that nothing
    // searching the markup finds them.
    assert!(f.body.html_only);
    assert!(!f.body.text.contains("блокує"), "the markup does not say it");
    assert!(f.body.visible.contains("Zimbra Webmail блокує доставку"), "{}", f.body.visible);
    assert!(f.body.visible.contains("clerk@oda.example.gov.ua"));
    assert!(!f.body.visible.contains("FONT-SIZE"), "styles are not what a reader sees");

    // And the one link, taken apart.
    assert_eq!(f.links.len(), 1, "{:?}", f.links);
    let link = &f.links[0];
    assert_eq!(link.host, "firebasestorage.googleapis.com");
    assert_eq!(link.domain, "googleapis.com");
    assert_eq!(link.path, "/v0/b/some-bucket.appspot.com/o/RT-2nd-CNFM-0001.html");
    assert_eq!(link.ext, "html");
    assert_eq!(link.query, "alt=media&token=0000", "the entity in the address is read out");
    assert_eq!(link.text, "Вирішити зараз >");
    assert_eq!(link.source, "anchor");
    assert!(f.attachments.is_empty());
}

#[test]
fn a_link_is_taken_apart_however_it_is_written() {
    let html = "\
From: a@example.org\r
To: b@example.org\r
Subject: links\r
Content-Type: text/html\r
\r
<a href=https://one.example/a.PDF>unquoted</a>
<a class=x href='https://user:pw@Two.Example:8443/dir/file.tar.gz?x=1#frag'>single</a>
<a href=\"https://three.example\">https://bank.example/login</a>
<a href=\"mailto:someone@example.org\">not a page</a>
<a href=\"https://four.example/track?u=https%3A%2F%2Fevil.test%2Fx\">go</a>
";
    let f = facts_of(html);
    let by_host = |h: &str| f.links.iter().find(|l| l.host == h).unwrap_or_else(|| panic!("{h} in {:?}", f.links));
    assert_eq!(f.links.len(), 4, "a mailto is not a link to a page");
    assert_eq!(by_host("one.example").ext, "pdf");
    let two = by_host("two.example");
    assert_eq!((two.path.as_str(), two.ext.as_str()), ("/dir/file.tar.gz", "gz"));
    assert_eq!((two.query.as_str(), two.fragment.as_str()), ("x=1", "frag"));
    let three = by_host("three.example");
    assert_eq!(three.text_host, "bank.example", "shown one address, given another");
    assert_eq!(three.path, "");
    assert!(by_host("four.example").redirect.starts_with("evil.test"));
    assert_eq!(by_host("one.example").redirect, "");
}

#[test]
fn an_address_in_plain_text_is_a_link_too() {
    let f = facts_of(
        "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n\
         Open https://files.example/get/report.zip today.\r\n",
    );
    assert_eq!(f.links.len(), 1);
    assert_eq!(f.links[0].source, "text");
    assert_eq!(f.links[0].ext, "zip");
    assert!(!f.body.html_only);
    assert_eq!(f.iocs.urls, vec!["https://files.example/get/report.zip".to_string()]);
}

#[test]
fn an_attachment_is_described_not_judged() {
    let f = facts_of(&with_attachment("Invoice.PDF.exe", b"MZ\x90\x00 This program cannot be run", "spf=fail"));
    let a = &f.attachments[0];
    assert_eq!(a.name, "Invoice.PDF.exe");
    assert_eq!(a.lower, "invoice.pdf.exe");
    assert_eq!(a.ext, "exe");
    assert_eq!(a.exts, vec!["pdf".to_string(), "exe".to_string()]);
    assert!(!a.is_zip && !a.encrypted && a.inner.is_empty());
    assert_eq!(a.md5.len(), 32);
    assert!(a.strings.iter().any(|s| s.contains("This program cannot be run")));
    assert_eq!(f.auth.spf, "fail");
    assert_eq!(f.auth.dkim, "none", "a result nobody wrote is none, not a pass");
}

#[test]
fn a_zip_says_what_is_in_it_and_whether_it_is_locked() {
    let locked = facts_of(&with_attachment("scan.zip", &encrypted_zip(), "spf=pass"));
    assert!(locked.attachments[0].is_zip && locked.attachments[0].encrypted);

    let mut bytes = Vec::new();
    {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut bytes));
        let options = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("word/vbaProject.bin", options).unwrap();
        zip.write_all(b"macro").unwrap();
        zip.start_file("Report.pdf.LNK", options).unwrap();
        zip.write_all(b"link").unwrap();
        zip.finish().unwrap();
    }
    let open = facts_of(&with_attachment("report.docm", &bytes, "spf=pass"));
    let a = &open.attachments[0];
    assert!(a.is_zip && !a.encrypted);
    assert_eq!(a.inner, vec!["word/vbaproject.bin".to_string(), "report.pdf.lnk".to_string()]);
}

#[test]
fn a_pdf_gives_up_the_addresses_it_links_to() {
    let pdf = b"%PDF-1.7\n1 0 obj << /Type /Action /S /URI /URI (https://files.example/Update.ZIP) >> endobj\n\
                2 0 obj (see https://prose.example/not-a-link.zip in the text) endobj\n";
    let f = facts_of(&with_attachment("notice.pdf", pdf, "spf=pass"));
    let links = &f.attachments[0].links;
    assert_eq!(links.len(), 1, "{links:?}");
    assert_eq!(links[0].url, "https://files.example/update.zip");
    assert_eq!((links[0].path.as_str(), links[0].ext.as_str()), ("/update.zip", "zip"));
    assert_eq!(f.attachments[0].bytes, pdf.to_vec());
}

#[test]
fn the_benign_message_has_nothing_to_say() {
    let f = facts_of(BENIGN);
    assert!(f.links.is_empty() && f.attachments.is_empty() && f.filters.symbols.is_empty());
    assert_eq!(f.auth.dmarc, "pass");
    assert_eq!(f.headers.reply_to.address, "");
    assert_eq!(f.body.parts.len(), 1);
    assert_eq!(f.body.parts[0].kind, "plain");
}
