//! The rules the module is built with: what each is worth, and that together
//! they still say what the hard-coded checks they replaced said.

use super::*;
use crate::facts;
use crate::rules::{RuleSet, Verdict, LISTS, PACKS};

/// A message from a sender nothing is wrong with, carrying `body` and
/// `attachments`. `extra` is whole header lines, each ending in `\r\n`.
fn mail(auth: &str, extra: &str, body: (&str, &str), attachments: &[(&str, &[u8])]) -> String {
    let mut out = format!(
        "From: Anna <anna@example.org>\r\n\
         To: analyst@example.org\r\n\
         Subject: Notes\r\n\
         Authentication-Results: mx.example.org; {auth}\r\n\
         {extra}\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\
         \r\n\
         --B\r\n\
         Content-Type: text/{}; charset=utf-8\r\n\
         \r\n\
         {}\r\n",
        body.0, body.1
    );
    for (name, bytes) in attachments {
        out.push_str(&format!(
            "--B\r\n\
             Content-Type: application/octet-stream; name=\"{name}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"{name}\"\r\n\
             \r\n\
             {}\r\n",
            STANDARD.encode(bytes)
        ));
    }
    out.push_str("--B--\r\n");
    out
}

const PASS: &str = "spf=pass; dkim=pass; dmarc=pass";
const PLAIN: (&str, &str) = ("plain", "See you at one.");

fn judged(content: &str) -> Verdict {
    let mail = mailparse::parse_mail(content.as_bytes()).expect("a message");
    let verdict = RuleSet::builtin().evaluate(&facts::gather(&mail));
    assert!(verdict.problems.is_empty(), "{:?}", verdict.problems);
    verdict
}

fn ids(v: &Verdict) -> Vec<&str> {
    v.hits.iter().map(|h| h.id.as_str()).collect()
}

fn pts(v: &Verdict, id: &str) -> Option<u32> {
    v.hits.iter().find(|h| h.id == id).map(|h| h.pts)
}

/// What is written beside the first attachment, in English.
fn note(content: &str, test: &str) -> String {
    let v = crate::parser::parse(&eml_file(test, content)).unwrap();
    v["attachments"][0]["note"]["text"]["en"].as_str().unwrap_or("OK").to_string()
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

// ---- the files themselves --------------------------------------------------

#[test]
fn the_built_in_rules_all_load() {
    let set = RuleSet::builtin();
    assert!(set.problems().is_empty(), "{:?}", set.problems());
    assert!(set.ids().len() >= 20, "only {} rules", set.ids().len());
}

/// A pack or a list that is in the folder and not in the build is a rule
/// somebody wrote and nobody runs.
#[test]
fn every_file_in_the_rules_folder_is_built_in() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
    let stems = |dir: &std::path::Path, ext: &str| -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == ext))
            .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
            .collect();
        out.sort();
        out
    };
    let mut packs: Vec<String> = PACKS.iter().map(|(n, _)| n.to_string()).collect();
    packs.sort();
    assert_eq!(stems(&dir, "toml"), packs);
    let lists: Vec<String> = LISTS.iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(stems(&dir.join("lists"), "txt"), lists);
}

/// A rule is read out to the analyst, so it has to have something to say in
/// both languages — and a note that carries a name found in the file has to
/// say where the name goes.
#[test]
fn every_rule_speaks_both_languages() {
    let set = RuleSet::builtin();
    for (id, title, note, has_detail, over) in set.described() {
        for lang in ["en", "uk"] {
            assert!(title.get(lang).is_some_and(|t| !t.is_empty()), "{id} has no {lang} title");
        }
        assert_ne!(title["en"], title["uk"], "{id}: the Ukrainian title is a copy of the English");
        if over {
            for lang in ["en", "uk"] {
                let said = note.get(lang).unwrap_or_else(|| panic!("{id} has no {lang} note"));
                assert_eq!(said.contains("{}"), has_detail, "{id}: {lang} note {said:?} and its detail disagree");
            }
        } else {
            assert!(note.is_empty(), "{id} has a note and no attachment to write it beside");
        }
    }
}

// ---- what each is worth ----------------------------------------------------

#[test]
fn an_authenticated_empty_message_scores_nothing() {
    let v = judged(&mail(PASS, "", PLAIN, &[]));
    assert_eq!(v.score, 0);
    assert!(v.hits.is_empty(), "{:?}", ids(&v));
    assert_eq!(judged(BENIGN).score, 0);
}

#[test]
fn each_failed_check_carries_its_own_weight() {
    let elsewhere = "Reply-To: collector@evil.test\r\n";
    assert_eq!(judged(&mail("spf=fail; dkim=pass", "", PLAIN, &[])).score, 15);
    assert_eq!(judged(&mail("spf=pass; dkim=fail", "", PLAIN, &[])).score, 15);
    // Nothing said about a check is not a pass.
    assert_eq!(judged(&mail("dkim=pass", "", PLAIN, &[])).score, 15);
    assert_eq!(judged(&mail(PASS, elsewhere, PLAIN, &[])).score, 30);
    let all = judged(&mail("spf=softfail; dkim=none", elsewhere, PLAIN, &[]));
    assert_eq!(all.score, 60);
    assert_eq!(ids(&all), vec!["auth.spf", "auth.dkim", "sender.reply_to"]);
    // A reply address that is the sender's own is not somewhere else.
    assert_eq!(judged(&mail(PASS, "Reply-To: anna@example.org\r\n", PLAIN, &[])).score, 0);
}

#[test]
fn an_executable_attachment_outweighs_every_header() {
    let one = judged(&mail(PASS, "", PLAIN, &[("setup.exe", b"MZ")]));
    assert_eq!(one.score, 40);
    assert_eq!(ids(&one), vec!["attachment.runs"]);
    assert_eq!(one.hits[0].severity, "warning");

    // Two of them are worse than one — and are still two warnings.
    let two = judged(&mail(PASS, "", PLAIN, &[("setup.exe", b"MZ"), ("update.lnk", b"L")]));
    assert_eq!(two.score, 80);
    assert_eq!(two.hits[0].marked.len(), 2);
    assert_eq!(two.hits[0].severity, "warning");
}

#[test]
fn an_old_office_document_is_a_warning_and_a_macro_one_is_not() {
    let old = judged(&mail(PASS, "", PLAIN, &[("report.doc", b"\xD0\xCF\x11\xE0"), ("sheet.XLS", b"\xD0\xCF")]));
    assert_eq!((old.score, ids(&old)), (80, vec!["attachment.legacy_office"]));

    let named = judged(&mail(PASS, "", PLAIN, &[("report.docm", b"PK")]));
    assert_eq!((named.score, ids(&named)), (100, vec!["attachment.macro_format"]));
    assert_eq!(named.hits[0].severity, "critical");

    // A macro in a document whose name does not admit to one.
    let hidden = mail(PASS, "", PLAIN, &[("report.docx", &zip_of(&["word/document.xml", "word/vbaProject.bin"]))]);
    assert_eq!(ids(&judged(&hidden)), vec!["attachment.macro"]);
    assert_eq!(note(&hidden, "vba"), "CRITICAL (Office macro detected)");

    // One that does is said once, by its name.
    let both = mail(PASS, "", PLAIN, &[("report.docm", &zip_of(&["word/vbaProject.bin"]))]);
    assert_eq!(ids(&judged(&both)), vec!["attachment.macro_format"]);
    assert_eq!(note(&both, "vba_named"), "SUSPICIOUS (Macro-enabled format)");

    // And an ordinary modern document is left alone.
    let clean = mail(PASS, "", PLAIN, &[("report.docx", &zip_of(&["word/document.xml", "[Content_Types].xml"]))]);
    assert_eq!(judged(&clean).score, 0);
    assert_eq!(note(&clean, "docx_ok"), "OK");
}

#[test]
fn a_program_inside_an_archive_is_named() {
    let inside = mail(PASS, "", PLAIN, &[("scan.zip", &zip_of(&["readme.txt", "Invoice.pdf.EXE"]))]);
    assert_eq!(ids(&judged(&inside)), vec!["attachment.hidden_in_archive"]);
    assert_eq!(note(&inside, "in_zip"), "SUSPICIOUS (Hidden: invoice.pdf.exe)");

    // Padded with spaces so the real extension is off the edge of the column.
    let padded = mail(PASS, "", PLAIN, &[("scan.zip", &zip_of(&["invoice.pdf                .scr"]))]);
    assert_eq!(ids(&judged(&padded)), vec!["attachment.hidden_in_archive"]);

    // An archive this module cannot open still has its names in its bytes.
    let rar = b"Rar!\x1a\x07\x00\x00\x00\x00payment_details.exe\x00\x00more";
    let unopened = mail(PASS, "", PLAIN, &[("scan.rar", rar)]);
    assert_eq!(ids(&judged(&unopened)), vec!["attachment.archive_payload"]);
    assert_eq!(note(&unopened, "in_rar"), "SUSPICIOUS (Archive contains: payment_details.exe)");

    // A document's name with a program's extension after it, in any file.
    let disguised = mail(PASS, "", PLAIN, &[("photo.img", b"\x00\x00\x00contract.pdf.lnk\x00\x00")]);
    assert_eq!(ids(&judged(&disguised)), vec!["attachment.hidden_name"]);
    assert_eq!(note(&disguised, "in_img"), "SUSPICIOUS (Hidden: contract.pdf.lnk)");

    // An archive of documents is an archive of documents.
    let clean = mail(PASS, "", PLAIN, &[("scan.zip", &zip_of(&["a.pdf", "b/c.txt"]))]);
    assert_eq!(judged(&clean).score, 0);
}

/// A password beside an archive is the shape of a payload posted past a
/// scanner, and on its own it is enough to condemn the message.
#[test]
fn an_archive_with_its_password_is_decisive() {
    let archive: (&str, &[u8]) = ("documents.rar", b"Rar!\x1a\x07\x00");
    let said = ("plain", "Документи в архіві, пароль: 2026");
    let v = judged(&mail(PASS, "", said, &[archive]));
    assert_eq!(v.score, 100);
    assert_eq!(ids(&v), vec!["attachment.archive_password"]);

    // In the subject is in the message.
    let subject = mail(PASS, "", PLAIN, &[archive]).replace("Subject: Notes", "Subject: Password 2026");
    assert_eq!(ids(&judged(&subject)), vec!["attachment.archive_password"]);

    // The archive alone is not, and neither is the word.
    assert_eq!(judged(&mail(PASS, "", PLAIN, &[archive])).score, 0);
    assert_eq!(judged(&mail(PASS, "", said, &[("notes.txt", b"hi")])).score, 0);

    // One that is locked says so even without the word.
    let locked = judged(&mail(PASS, "", PLAIN, &[("documents.zip", &encrypted_zip())]));
    assert_eq!((locked.score, ids(&locked)), (20, vec!["attachment.encrypted_zip"]));
    let both = judged(&mail(PASS, "", said, &[("documents.zip", &encrypted_zip())]));
    assert_eq!(both.score, 100);
    assert_eq!(ids(&both), vec!["attachment.encrypted_zip", "attachment.archive_password"]);
}

#[test]
fn urgency_is_counted_word_by_word() {
    let v = judged(&mail(PASS, "", ("plain", "ТЕРМІНОВО: штраф за заборгованість"), &[]));
    assert_eq!(pts(&v, "text.pressure"), Some(6), "three words, two points each");
    assert_eq!(v.hits[0].severity, "warning");

    // The subject is part of what is said.
    let subject = mail(PASS, "", PLAIN, &[]).replace("Subject: Notes", "Subject: Увага, наказ");
    assert_eq!(pts(&judged(&subject), "text.pressure"), Some(4));

    assert_eq!(pts(&judged(&mail(PASS, "", PLAIN, &[])), "text.pressure"), None);
}

#[test]
fn text_hidden_from_the_reader_is_an_anomaly() {
    for hidden in ["<p style=\"display:none\">x</p>", "<span style=\"FONT-SIZE: 0\">x</span>"] {
        let v = judged(&mail(PASS, "", ("html", hidden), &[]));
        assert_eq!(pts(&v, "html.hidden_text"), Some(20), "{hidden}");
    }
    assert_eq!(judged(&mail(PASS, "", ("html", "<p>an ordinary paragraph</p>"), &[])).score, 0);
    // The same words in plain text are words, not styling.
    assert_eq!(judged(&mail(PASS, "", ("plain", "use display:none here"), &[])).score, 0);
}

/// A link that reads as one place and goes to another is the whole mechanism
/// of a phishing message.
#[test]
fn a_link_that_lies_about_where_it_goes_is_an_anomaly() {
    let lying = "<a href=\"http://evil.test/x\">http://bank.example/login</a>";
    let v = judged(&mail(PASS, "", ("html", lying), &[]));
    assert_eq!(pts(&v, "html.link_mismatch"), Some(20));

    let twice = format!("{lying} and <a href=\"https://evil.test/y\"><b>https://Shop.Example/</b></a>");
    assert_eq!(pts(&judged(&mail(PASS, "", ("html", &twice), &[])), "html.link_mismatch"), Some(40));

    let honest = "<a href=\"http://bank.example/login\">http://bank.example/login</a> <a href=\"http://bank.example/\">our site</a>";
    assert_eq!(judged(&mail(PASS, "", ("html", honest), &[])).score, 0);
}

#[test]
fn a_wallet_in_the_text_is_worth_half_the_score() {
    let v = judged(&mail(PASS, "", ("plain", "Send 0.5 BTC to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq today"), &[]));
    assert_eq!(pts(&v, "text.wallet"), Some(50));
}

#[test]
fn the_worst_message_still_scores_one_hundred() {
    let body = (
        "html",
        "<p style=\"display:none\">x</p> ТЕРМІНОВО штраф, пароль 1234. Confirm your account: \
         <a href=\"https://r.example.com/c?url=https%3A%2F%2Fevil.example.net/login#YW5hbHlzdEBleGFtcGxlLm9yZw\">http://bank.example/</a> \
         bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq analyst@example.org",
    );
    let message = mail(
        "spf=fail; dkim=fail",
        "Reply-To: cert.gov.ua@collector.test\r\n",
        body,
        &[("invoice.pdf.exe", b"MZ"), ("report.docm", b"PK"), ("scan.zip", &encrypted_zip())],
    )
    .replace("anna@example.org", "anna@elsewhere.test");
    let v = judged(&message);
    assert_eq!(v.score, 100, "the score is a percentage, not a tally");
    let total: u32 = v.hits.iter().map(|h| h.pts).sum();
    assert!(total > 500, "every rule still says what it gave: {total}");
    for id in [
        "auth.spf",
        "auth.dkim",
        "sender.reply_to",
        "sender.names_recipient_domain",
        "sender.domain_in_local",
        "text.pressure",
        "text.wallet",
        "text.credential_ask",
        "link.cloaked",
        "link.carries_recipient",
        "html.hidden_text",
        "html.link_mismatch",
        "attachment.double_ext",
        "attachment.macro_format",
        "attachment.encrypted_zip",
        "attachment.archive_password",
    ] {
        assert!(ids(&v).contains(&id), "{id} did not fire: {:?}", ids(&v));
    }
}

/// The lure this rule system was started for. What the old checks made of it
/// is what these rules make of it — the ones that see through it come next.
#[test]
fn the_mailbox_lure_scores_what_the_old_checks_gave_it() {
    let v = judged(&mailbox_lure());
    assert_eq!(ids(&v), vec!["sender.reply_to", "sender.names_recipient_domain"]);
    assert_eq!(v.score, 50);
}
