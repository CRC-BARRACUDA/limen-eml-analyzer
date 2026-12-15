//! An Outlook `.msg` is read as the mail in it.
//!
//! Read as an `.eml` it gives up its headers — they lie in it as plain text —
//! and nothing else, and a message nothing could be found in was once called
//! clean. The fixtures are built here, stream by stream, the way Outlook
//! saves one: the first after a real message with its addresses replaced,
//! which said its text was UTF-8 and held it in Windows-1251.

use std::io::{Cursor, Write};

use super::*;
use crate::msg;

type Msg = cfb::CompoundFile<Cursor<Vec<u8>>>;

/// The table of a message's short properties: `header` bytes of counts, then
/// sixteen bytes for each number.
fn properties(header: usize, numbers: &[(u32, u32)]) -> Vec<u8> {
    let mut out = vec![0u8; header];
    for (tag, value) in numbers {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
    }
    out
}

fn put(file: &mut Msg, path: &str, bytes: &[u8]) {
    file.create_stream(path).unwrap().write_all(bytes).unwrap();
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn cp1251(text: &str) -> Vec<u8> {
    encoding_rs::WINDOWS_1251.encode(text).0.into_owned()
}

fn saved(file: Msg) -> Vec<u8> {
    file.into_inner().into_inner()
}

fn written(test: &str, bytes: &[u8]) -> String {
    let dir = std::env::temp_dir().join("eml-analyzer-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{test}.msg"));
    std::fs::write(&path, bytes).unwrap();
    path.to_string_lossy().into_owned()
}

/// A zip holding one file of this name.
fn zip_of(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    {
        let mut zip = zip::ZipWriter::new(Cursor::new(&mut bytes));
        let options = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file(name, options).unwrap();
        zip.write_all(b"contents").unwrap();
        zip.finish().unwrap();
    }
    bytes
}

const TRANSPORT: &str = "Received: from mx1.oda-one.example.gov.ua (192.0.2.10) by mx.example.net\r\n\
     \twith ESMTPS; Mon, 14 Dec 2026 11:55:21 +0000\r\n\
     Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=oda-one.example.gov.ua;\r\n\
     \tdkim=pass header.d=oda-one.example.gov.ua; dmarc=pass header.from=oda-one.example.gov.ua\r\n\
     MIME-Version: 1.0\r\n\
     From: clerk <clerk@oda-one.example.gov.ua>\r\n\
     To: office@oda-two.example.gov.ua\r\n\
     Subject: =?UTF-8?Q?=D0=B2=D1=96=D0=B4=D0=BF=D0=BE=D0=B2=D1=96=D0=B4=D1=8C?=\r\n\
     Message-ID: <0123456789abcdef@oda-one.example.gov.ua>\r\n\
     Content-Type: multipart/mixed;\r\n\
     \tboundary=\"=_the_original_boundary\"\r\n\
     Return-Path: clerk@oda-one.example.gov.ua\r\n";

/// The message as it was saved from Outlook: byte strings, said to be UTF-8,
/// written in the page of the language it names — Ukrainian.
fn the_lure() -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    let pages = [(0x3FDE_0003, 65001), (0x3FF1_0003, 1058), (0x3FFD_0003, 65001)];
    put(&mut file, "/__properties_version1.0", &properties(32, &pages));
    put(&mut file, "/__substg1.0_007D001E", TRANSPORT.as_bytes());
    put(&mut file, "/__substg1.0_1000001E", &cp1251("Доброго дня, відповідь щодо критичності\r\n"));
    let at = "/__attach_version1.0_#00000000";
    file.create_storage(at).unwrap();
    put(&mut file, &format!("{at}/__properties_version1.0"), &properties(8, &[]));
    put(&mut file, &format!("{at}/__substg1.0_3704001E"), b"DEF0~1.zip");
    put(&mut file, &format!("{at}/__substg1.0_3707001E"), &cp1251("щодо запиту.zip"));
    let shortcut = format!("щодо запиту.pdf{}.lnk", "\u{2800}".repeat(164));
    put(&mut file, &format!("{at}/__substg1.0_37010102"), &zip_of(&shortcut));
    saved(file)
}

#[test]
fn an_outlook_message_is_scored_as_the_mail_in_it() {
    let bytes = the_lure();
    let v = crate::parser::parse(&written("outlook_lure", &bytes)).unwrap();

    assert_eq!(v["scoring"]["score"], 100);
    let fired: Vec<&str> = v["scoring"]["triggers"].as_array().unwrap().iter().filter_map(|t| t["id"].as_str()).collect();
    assert!(fired.contains(&"attachment.hidden_in_archive"), "{fired:?}");
    assert!(fired.contains(&"attachment.invisible_in_name"), "{fired:?}");

    // Who sent it is what the mail servers wrote, not what Outlook shows.
    assert_eq!(v["headers"]["from"], "clerk <clerk@oda-one.example.gov.ua>");
    assert_eq!(v["headers"]["subject"], "відповідь");
    assert_eq!(v["headers"]["spf_pass"], true);
    assert_eq!(v["headers"]["dkim_pass"], true);

    // The file's long name, in the page it was really written in.
    assert_eq!(v["attachments"][0]["filename"], "щодо запиту.zip");
    // The hash is of the file that was opened.
    assert_eq!(v["eml_hash"], json!(hex::encode(<md5::Md5 as md5::Digest>::digest(&bytes))));
}

/// Why this is here. The headers of a `.msg` can be read out of it as if it
/// were text; its files cannot, and it was given 0 out of 100.
#[test]
fn read_as_text_the_same_file_shows_its_headers_and_none_of_its_files() {
    let bytes = the_lure();
    let as_text = mailparse::parse_mail(&bytes).unwrap();
    assert!(crate::facts::gather(&as_text).attachments.is_empty());

    let eml = msg::to_eml(&bytes).unwrap();
    let as_mail = mailparse::parse_mail(&eml).unwrap();
    let facts = crate::facts::gather(&as_mail);
    assert_eq!(facts.attachments.len(), 1);
    assert_eq!(facts.body.visible.trim(), "Доброго дня, відповідь щодо критичності");
    assert_eq!(facts.auth.dmarc, "pass");
    // One body: the lines about the original one are not carried over.
    assert_eq!(String::from_utf8_lossy(&eml).matches("Content-Type: multipart/").count(), 1);
}

/// A message that never crossed a mail server — a draft, a sent item — has
/// no transport headers. Who it is from and to is in its properties, in
/// UTF-16 as Outlook saves them now.
#[test]
fn a_message_with_no_transport_headers_is_given_the_ones_its_properties_say() {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    put(&mut file, "/__properties_version1.0", &properties(32, &[]));
    put(&mut file, "/__substg1.0_0037001F", &wide("Рахунок на оплату"));
    put(&mut file, "/__substg1.0_0C1A001F", &wide("Бухгалтерія"));
    put(&mut file, "/__substg1.0_5D01001F", &wide("billing@partner.example"));
    put(&mut file, "/__substg1.0_1000001F", &wide("Див. вкладення."));
    put(&mut file, "/__substg1.0_10130102", "<p>Див. <a href=\"https://files.example/invoice.exe\">рахунок</a></p>".as_bytes());
    file.create_storage("/__recip_version1.0_#00000000").unwrap();
    put(&mut file, "/__recip_version1.0_#00000000/__substg1.0_39FE001F", &wide("analyst@example.org"));

    let eml = msg::to_eml(&saved(file)).unwrap();
    let mail = mailparse::parse_mail(&eml).unwrap();
    let facts = crate::facts::gather(&mail);
    assert_eq!(facts.headers.subject, "Рахунок на оплату");
    assert_eq!(facts.headers.from.name, "Бухгалтерія");
    assert_eq!(facts.headers.from.address, "billing@partner.example");
    assert_eq!(facts.headers.to.address, "analyst@example.org");
    assert_eq!(facts.body.parts.len(), 2);
    assert_eq!(facts.links[0].host, "files.example");
}

/// A forward: the message that matters is attached to the one that arrived,
/// whole, and the file is attached to that.
#[test]
fn a_message_attached_to_the_message_is_opened_too() {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    put(&mut file, "/__properties_version1.0", &properties(32, &[]));
    put(&mut file, "/__substg1.0_0037001F", &wide("FW: please look"));
    put(&mut file, "/__substg1.0_1000001F", &wide("Is this real?"));
    let outer = "/__attach_version1.0_#00000000";
    file.create_storage(outer).unwrap();
    put(&mut file, &format!("{outer}/__substg1.0_3001001F"), &wide("the original"));
    let inner = format!("{outer}/__substg1.0_3701000D");
    file.create_storage(&inner).unwrap();
    put(&mut file, &format!("{inner}/__properties_version1.0"), &properties(24, &[(0x3FF1_0003, 1058)]));
    put(&mut file, &format!("{inner}/__substg1.0_1000001E"), &cp1251("Терміново оплатіть"));
    let nested = format!("{inner}/__attach_version1.0_#00000000");
    file.create_storage(&nested).unwrap();
    put(&mut file, &format!("{nested}/__substg1.0_3707001F"), &wide("invoice.pdf.exe"));
    put(&mut file, &format!("{nested}/__substg1.0_37010102"), b"MZ and the rest");

    let v = crate::parser::parse(&written("outlook_forward", &saved(file))).unwrap();
    assert_eq!(v["attachments"][0]["filename"], "invoice.pdf.exe");
    assert_eq!(v["scoring"]["score"], 100);
}

/// An old Word document is a compound file as well, and is not a message:
/// saying so is better than a score for it.
#[test]
fn a_compound_file_that_is_not_a_message_is_refused_and_an_eml_is_left_alone() {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    put(&mut file, "/WordDocument", b"not a message");
    let said = crate::parser::parse(&written("outlook_not", &saved(file))).unwrap_err();
    assert!(said.contains("not an Outlook message"), "{said}");

    assert!(!msg::is_compound(BENIGN.as_bytes()));
    let v = crate::parser::parse(&eml_file("outlook_eml", BENIGN)).unwrap();
    assert_eq!(v["scoring"]["score"], 0);
    assert_eq!(v["headers"]["subject"], "Lunch on Thursday");
}
