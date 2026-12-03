//! Asking for newer rules: what is installed, and what is turned away.

use super::*;
use crate::pack::{self, Version};
use crate::update::{self, Outcome};
use std::io::Write;
use std::path::{Path, PathBuf};

fn release(version: &str) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let stored = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, text) in [("rules/VERSION", version), ("rules/mine.toml", "[[rule]]\nid = \"release.only\"\nscore = 7\nwhen = 'true'\n")] {
        zip.start_file(name, stored).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn store(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("eml-analyzer-tests").join(format!("update-{test}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A release on the other end: its archive, and something for a signature.
fn serving(archive: Vec<u8>) -> impl Fn(&str, &Path) -> Result<(), String> {
    move |address, to| {
        assert!(address.starts_with("https://github.com/CRC-BARRACUDA/eml-analyzer-rules/releases/latest/download/rules.zip"), "{address}");
        let bytes: &[u8] = if address.ends_with(".sig") { b"a signature" } else { &archive };
        std::fs::write(to, bytes).map_err(|e| e.to_string())
    }
}

fn team(_: &str, _: &str) -> Result<String, String> {
    Ok("CRC-BARRACUDA".into())
}

fn v(text: &str) -> Version {
    Version::parse(text).unwrap()
}

#[test]
fn a_newer_signed_release_is_installed_and_is_what_loads_next_time() {
    let store = store("newer");
    let Ok(Outcome::Updated(rules)) = update::update(&store, &v("1.0.0"), serving(release("9000.2.0")), team) else {
        panic!("not installed");
    };
    assert_eq!(rules.version, "9000.2.0");
    assert_eq!(rules.signed_by.as_deref(), Some("CRC-BARRACUDA"));
    // Kept as downloaded, both files, and nothing left half-way.
    assert!(store.join(pack::ARCHIVE).is_file() && store.join(pack::SIGNATURE).is_file());
    assert!(!store.join("incoming").exists());
    let again = pack::installed(&store, team).unwrap().expect("read back");
    assert_eq!(again.version, "9000.2.0");
}

#[test]
fn an_older_release_cannot_be_handed_back() {
    let store = store("replay");
    assert!(matches!(update::update(&store, &v("1.0.0"), serving(release("9000.2.0")), team), Ok(Outcome::Updated(_))));
    // The same one again, and one from before it: signed, and not newer.
    for old in ["9000.2.0", "9000.1.0"] {
        assert!(matches!(update::update(&store, &v("9000.2.0"), serving(release(old)), team), Ok(Outcome::Current)), "{old}");
    }
    assert_eq!(pack::installed(&store, team).unwrap().unwrap().version, "9000.2.0", "what was installed is still there");
}

#[test]
fn a_release_that_is_not_the_team_s_changes_nothing() {
    let store = store("stranger");
    assert!(matches!(update::update(&store, &v("1.0.0"), serving(release("9000.2.0")), team), Ok(Outcome::Updated(_))));

    let stranger = |_: &str, _: &str| -> Result<String, String> { Err("signed by an unknown key, ABCD".into()) };
    let why = update::update(&store, &v("9000.2.0"), serving(release("9000.3.0")), stranger).err().unwrap();
    assert!(why.contains("unknown key"), "{why}");
    let why = update::update(&store, &v("9000.2.0"), serving(b"<html>sign in</html>".to_vec()), team).err().unwrap();
    assert!(why.contains("not a zip"), "{why}");
    let offline = |_: &str, _: &Path| -> Result<(), String> { Err("the download did not get there: could not resolve host".into()) };
    let why = update::update(&store, &v("9000.2.0"), offline, team).err().unwrap();
    assert!(why.contains("did not get there"), "{why}");

    assert_eq!(pack::installed(&store, team).unwrap().unwrap().version, "9000.2.0");
    assert!(!store.join("incoming").exists(), "nothing downloaded is left lying about");
}

#[test]
fn the_start_screen_offers_the_update() {
    // One step in: the start screen leads to the rules, and the rules to it.
    let a = EmlAnalyzer::default();
    assert!(a.idle_view("en").to_string().contains("\"rules\""));
    // Updating is not a button: it happens by itself when the screen opens.
    let said = a.rules_view("en").to_string();
    assert!(!said.contains("update_rules"), "{said}");
    assert!(said.contains("Open rules") && said.contains("open_rules"), "{said}");
}

#[test]
fn a_download_and_its_install_are_two_steps() {
    // What the background check does: fetch off to the side, install later.
    let store = store("two-steps");
    update::download(&store, serving(release("9000.4.0"))).unwrap();
    assert!(pack::installed(&store, team).unwrap().is_none(), "downloaded is not installed");
    assert!(matches!(update::install(&store, &v("1.0.0"), team), Ok(Outcome::Updated(_))));
    assert_eq!(pack::installed(&store, team).unwrap().unwrap().version, "9000.4.0");

    // A download that fails leaves nothing to install.
    let offline = |_: &str, _: &Path| -> Result<(), String> { Err("the download did not get there".into()) };
    assert!(update::download(&store, offline).is_err());
    assert!(!store.join("incoming").exists());
    assert!(update::install(&store, &v("9000.4.0"), team).is_err());
}

#[test]
fn no_screen_asks_to_be_drawn_again_by_itself() {
    // A screen that did would replace itself while the user was in a pop-up
    // over it, and close the pop-up.
    let a = EmlAnalyzer::default();
    for view in [a.idle_view("en"), a.rules_view("en"), a.custom_view("en")] {
        assert!(view.get("auto").is_none(), "no asking again: {view}");
    }
}
