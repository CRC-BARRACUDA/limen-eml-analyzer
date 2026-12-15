//! A release of the rules: what is read out of one, and when it is used.

use super::*;
use crate::pack::{self, Version};
use std::io::Write;
use std::path::PathBuf;

/// An archive as `git archive --format=zip -0` makes it: nothing compressed.
fn archive(files: &[(&str, &str)]) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let stored = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, text) in files {
        zip.start_file(*name, stored).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

const ONE_RULE: &str = "[[rule]]\nid = \"release.only\"\ntitle = { en = \"From the release\" }\nscore = 7\nwhen = 'in_list(headers.from.domain, \"mine\")'\n";

fn release(version: &str) -> Vec<u8> {
    archive(&[
        ("README.md", "not rules"),
        ("rules/VERSION", version),
        ("rules/mine.toml", ONE_RULE),
        ("rules/lists/mine.txt", "example.org\n"),
        ("rules/lists/notes.md", "not a list"),
        ("rules/.hidden.toml", "not a pack"),
    ])
}

/// A release's two files in a folder of their own.
fn kept(test: &str, archive: Option<&[u8]>, signature: bool) -> PathBuf {
    let dir = std::env::temp_dir().join("eml-analyzer-tests").join(format!("pack-{test}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if let Some(bytes) = archive {
        std::fs::write(dir.join(pack::ARCHIVE), bytes).unwrap();
    }
    if signature {
        std::fs::write(dir.join(pack::SIGNATURE), b"a signature").unwrap();
    }
    dir
}

fn team(_: &str, _: &str) -> Result<String, String> {
    Ok("CRC-BARRACUDA".into())
}

fn stranger(_: &str, _: &str) -> Result<String, String> {
    Err("signed by an unknown key, ABCD".into())
}

#[test]
fn versions_are_numbers_and_the_larger_is_the_newer() {
    let v = |t: &str| Version::parse(t).unwrap();
    assert!(v("1.10.0") > v("1.9.3"));
    assert!(v("2026.12.3") > v("2026.11.30"));
    assert_eq!(v("1.4"), v("1.4.0"));
    assert_eq!(v("v1.4.0\n"), v("1.4.0"));
    for not in ["", "latest", "1..2", "1.2-rc1", "1.2.3.4.5", "-1"] {
        assert!(Version::parse(not).is_none(), "{not:?}");
    }
    // What this module is built with says which release it is.
    let _ = Version::builtin();
}

#[test]
fn a_release_is_its_version_its_packs_and_its_lists() {
    let pack = pack::read(&release("9000.1.0\n")).unwrap();
    assert_eq!(pack.version_text, "9000.1.0");
    let rules = pack.rules();
    assert!(rules.problems().is_empty(), "{:?}", rules.problems());
    // Its own rules and nothing else: not the built-in ones, not the stray files.
    assert_eq!(rules.ids(), vec!["release.only"]);
}

#[test]
fn an_archive_that_is_not_a_release_says_what_is_wrong_with_it() {
    let said = |bytes: &[u8]| pack::read(bytes).err().expect("refused");
    assert!(said(b"not an archive").contains("not a zip"));
    assert!(said(&archive(&[("rules/mine.toml", ONE_RULE)])).contains("VERSION"));
    assert!(said(&archive(&[("rules/VERSION", "newest"), ("rules/mine.toml", ONE_RULE)])).contains("not a version"));
    assert!(said(&archive(&[("rules/VERSION", "2.0.0")])).contains("no rules"));
    // Rules somewhere else in the archive are not rules.
    assert!(said(&archive(&[("rules/VERSION", "2.0.0"), ("other/mine.toml", ONE_RULE), ("rules/deep/mine.toml", ONE_RULE)])).contains("no rules"));

    // One made with compression: the method of its one entry said to be deflate.
    let mut squeezed = archive(&[("rules/VERSION", "2.0.0")]);
    squeezed[8] = 8;
    let central = squeezed.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    squeezed[central + 10] = 8;
    assert!(said(&squeezed).contains("without compression"), "{}", said(&squeezed));
}

#[test]
fn a_signed_newer_release_takes_the_place_of_the_built_in_rules() {
    let dir = kept("newer", Some(&release("9000.1.0")), true);
    let active = pack::installed(&dir, team).unwrap().expect("used");
    assert_eq!(active.version, "9000.1.0");
    assert_eq!(active.signed_by.as_deref(), Some("CRC-BARRACUDA"));
    assert_eq!(active.rules.ids(), vec!["release.only"]);
}

#[test]
fn a_release_nobody_signed_is_never_read() {
    // Not even opened: what is in it is not rules, and nobody finds out.
    let dir = kept("stranger", Some(b"not an archive"), true);
    let why = pack::installed(&dir, stranger).err().unwrap();
    assert!(why.contains("unknown key"), "{why}");

    let dir = kept("unsigned", Some(&release("9000.1.0")), false);
    let why = pack::installed(&dir, team).err().unwrap();
    assert!(why.contains("no signature"), "{why}");
}

#[test]
fn an_older_release_or_none_leaves_the_built_in_rules() {
    assert!(pack::installed(&kept("none", None, false), team).unwrap().is_none());
    assert!(pack::installed(&kept("old", Some(&release("0.0.1")), true), team).unwrap().is_none());
    // The same release as the one built in is not newer.
    let same = include_str!("../../rules-repo/rules/VERSION");
    assert!(pack::installed(&kept("same", Some(&release(same)), true), team).unwrap().is_none());
}

#[test]
fn a_release_this_module_cannot_use_any_rule_of_is_refused() {
    let future = archive(&[("rules/VERSION", "9000.1.0"), ("rules/mine.toml", &format!("schema = 4000\n{ONE_RULE}"))]);
    let why = pack::installed(&kept("future", Some(&future), true), team).err().unwrap();
    assert!(why.contains("schema"), "{why}");
}

#[test]
fn a_score_says_which_rules_made_it() {
    let v = crate::parser::parse(&eml_file("which_rules", BENIGN)).unwrap();
    assert_eq!(v["scoring"]["rules"]["version"], json!(include_str!("../../rules-repo/rules/VERSION").trim()));
    assert!(v["scoring"]["rules"]["signed_by"].is_null(), "built in");
    let said = scanned("which_rules_view", BENIGN).render_dashboard(false, false, "en").to_string();
    assert!(said.contains("(built in)"), "{said}");
}

#[test]
fn the_rules_in_use_can_be_written_out_to_be_read() {
    let dir = std::env::temp_dir().join("eml-analyzer-tests").join("pack-shown");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("stale.toml"), "from last time").unwrap();

    pack::Active::builtin().write_out(&dir).unwrap();
    // The files as the module was built with them, byte for byte.
    assert_eq!(std::fs::read_to_string(dir.join("auth.toml")).unwrap(), include_str!("../../rules-repo/rules/auth.toml"));
    assert_eq!(std::fs::read_to_string(dir.join("lists/dangerous_ext.txt")).unwrap(), include_str!("../../rules-repo/rules/lists/dangerous_ext.txt"));
    assert_eq!(std::fs::read_to_string(dir.join("VERSION")).unwrap().trim(), include_str!("../../rules-repo/rules/VERSION").trim());
    assert!(std::fs::read_to_string(dir.join("READ-ME.txt")).unwrap().contains("COPY"));
    assert!(!dir.join("stale.toml").exists(), "written afresh");

    // A release is shown as its own files, not the built-in ones.
    let store = kept("shown-release", Some(&release("9000.1.0")), true);
    let active = pack::installed(&store, team).unwrap().unwrap();
    active.write_out(&dir).unwrap();
    assert!(dir.join("mine.toml").is_file() && dir.join("lists/mine.txt").is_file());
    assert!(!dir.join("auth.toml").exists());
    assert!(std::fs::read_to_string(dir.join("READ-ME.txt")).unwrap().contains("signed by CRC-BARRACUDA"));
}

#[test]
fn a_rule_can_be_read_as_it_is_written() {
    let active = pack::Active::builtin();
    // Every rule in use is found, alone, in the file it is written in.
    for listed in active.rules.listing() {
        let rule = active.rule_text(listed.id).unwrap_or_else(|| panic!("{} has no text", listed.id));
        assert_eq!(rule.text.matches("[[rule]]").count(), 1, "{}: {}", listed.id, rule.text);
        assert!(rule.text.contains(&format!("\"{}\"", listed.id)), "{}", rule.text);
        assert!(rule.file.ends_with(".toml"));
    }
    let spf = active.rule_text("auth.spf").unwrap();
    assert_eq!(spf.file, "auth.toml");
    assert!(spf.text.contains("when") && !spf.text.contains("auth.dkim"), "{}", spf.text);
    // The lists it names come with it.
    let double = active.rule_text("attachment.double_ext").unwrap();
    assert!(double.lists.iter().any(|(_, entries)| *entries > 0), "{:?}", double.lists);
    assert!(active.rule_text("no.such.rule").is_none());

    // On the screen: a pop-up of its own, with the text in it.
    let a = EmlAnalyzer::default();
    assert!(a.rules_view("en").to_string().contains("rule_text"));
    let shown = a.rule_text_view(&json!({ "id": "auth.spf" }), "en");
    assert_eq!(shown["modal"], json!("eml_rule_text"));
    assert!(shown.to_string().contains("auth.spf != "), "{shown}");
}
