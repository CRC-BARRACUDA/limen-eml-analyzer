//! A file name that shows one ending and has another, by characters nobody
//! can see — and the ordinary names that must not be mistaken for one.
//!
//! The fixture is a real message with its addresses and names replaced: a zip
//! from a regional administration's own mailbox, somebody having broken into
//! it, so every authentication check passes. In the zip, a shortcut called
//! `….pdf`, then 164 braille blanks, then `.lnk`, and a document that is not
//! one beside it.

use super::*;
use crate::facts;
use crate::rules::{RuleSet, Verdict};

const RULE: &str = "attachment.invisible_in_name";

fn judged(content: &str) -> Verdict {
    let mail = mailparse::parse_mail(content.as_bytes()).expect("a message");
    let verdict = RuleSet::builtin().evaluate(&facts::gather(&mail));
    assert!(verdict.problems.is_empty(), "{:?}", verdict.problems);
    verdict
}

fn ids(v: &Verdict) -> Vec<&str> {
    v.hits.iter().map(|h| h.id.as_str()).collect()
}

/// A zip holding files of these names.
fn zip_of(names: &[&str]) -> Vec<u8> {
    use std::io::Write;
    let mut bytes = Vec::new();
    {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut bytes));
        let options = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for name in names {
            zip.start_file(*name, options).unwrap();
            zip.write_all(b"contents").unwrap();
        }
        zip.finish().unwrap();
    }
    bytes
}

/// An authenticated message from one administration to another, one line
/// long, with a zip of these names attached.
fn with_zip_of(names: &[&str]) -> String {
    format!(
        "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=oda-one.example.gov.ua; \
         dkim=pass header.d=oda-one.example.gov.ua; dmarc=pass header.from=oda-one.example.gov.ua\r\n\
         From: clerk <clerk@oda-one.example.gov.ua>\r\n\
         To: office@oda-two.example.gov.ua\r\n\
         Subject: reply to the request\r\n\
         Message-ID: <0123456789abcdef@oda-one.example.gov.ua>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\
         \r\n\
         --B\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Good afternoon, the reply on criticality\r\n\
         --B\r\n\
         Content-Type: application/zip; name=\"request.zip\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"request.zip\"\r\n\
         \r\n\
         {}\r\n\
         --B--\r\n",
        STANDARD.encode(zip_of(names))
    )
}

#[test]
fn a_shortcut_padded_out_of_sight_is_seen_for_what_it_is() {
    let shortcut = format!("щодо запиту.pdf{}.lnk", "\u{2800}".repeat(164));
    let v = judged(&with_zip_of(&[&shortcut, "список.docx"]));
    assert_eq!(v.score, 100);
    assert!(ids(&v).contains(&RULE), "{:?}", ids(&v));
    // The shortcut is found as well, by the rule that looks for programs.
    assert!(ids(&v).contains(&"attachment.hidden_in_archive"), "{:?}", ids(&v));
    // It passed every check a forgery fails, and says nothing alarming.
    assert!(!ids(&v).iter().any(|id| id.starts_with("auth.") || id.starts_with("text.")), "{:?}", ids(&v));
}

/// The padding is the tell, whatever comes after it: a name the list of
/// programs has never heard of is condemned all the same.
#[test]
fn every_way_of_hiding_an_ending_is_known() {
    for name in [
        "report.pdf\u{2800}.xyz",                   // braille blank, once
        "report.pdf\u{3164}\u{3164}.xyz",           // hangul filler
        "report.pdf\u{200b}\u{200b}\u{200b}.xyz",   // zero width spaces
        "report\u{202e}fdp.xyz",                    // drawn right to left
        "report.pdf          .xyz",                 // only spaces, but ten of them
    ] {
        let v = judged(&with_zip_of(&[name]));
        assert!(ids(&v).contains(&RULE), "{name:?}: {:?}", ids(&v));
        assert_eq!(v.score, 100, "{name:?}");
    }
}

/// On the attachment's own name too, not only inside an archive.
#[test]
fn the_attachments_own_name_is_read_as_well() {
    let v = judged(&with_attachment("scan.pdf\u{2800}\u{2800}\u{2800}.bin", b"bytes", "spf=pass; dkim=pass"));
    assert!(ids(&v).contains(&RULE), "{:?}", ids(&v));
}

/// A joiner is how Persian and a family of emoji are written; one stray zero
/// width space comes with a name copied from a web page; two spaces are a
/// typist. None of them is hiding anything.
#[test]
fn an_ordinary_name_in_any_script_is_left_alone() {
    let v = judged(&with_zip_of(&[
        "Звіт за 2026 рік (остаточний).docx",
        "می\u{200c}خواهم.pdf",
        "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}.jpg",
        "copied\u{200b}name.pdf",
        "two  spaces.pdf",
        "تقرير.pdf",
    ]));
    assert!(ids(&v).is_empty(), "{:?}", ids(&v));
    assert_eq!(v.score, 0);
}

/// A hash is of one file. The list is read — a line of it is found — and a
/// file that is not on it is not accused.
#[test]
fn a_known_file_is_known_by_its_hash_and_no_other_is() {
    let set = RuleSet::builtin();
    assert!(set.ids().contains(&"attachment.known_bad"));
    let v = judged(&with_zip_of(&["notes.txt"]));
    assert!(!ids(&v).contains(&"attachment.known_bad"), "{:?}", ids(&v));

    // The same rule over a list that does hold this file's hash.
    let content = with_attachment("notes.txt", b"bytes", "spf=pass; dkim=pass");
    let mail = mailparse::parse_mail(content.as_bytes()).unwrap();
    let facts = facts::gather(&mail);
    let pack = "[[rule]]\nid = \"t.known\"\ntitle = { en = \"known\" }\nover = \"attachments\"\nscore = 100\nwhen = 'in_list(a.md5, \"seen\")'\n";
    let list = format!("# where it was seen\n{}  # a note\n", facts.attachments[0].md5.to_uppercase());
    let set = RuleSet::from_sources(&[("t", pack)], &[("seen", &list)]);
    assert!(set.problems().is_empty(), "{:?}", set.problems());
    assert_eq!(set.evaluate(&facts).score, 100);
}
