//! The user's own rules: what they add, and what they cannot touch.

use super::*;
use crate::facts::{self, Facts};
use crate::pack::{self, Active};
use crate::rules::RuleSet;

fn facts_of(content: &str) -> Facts {
    facts::gather(&mailparse::parse_mail(content.as_bytes()).expect("a message"))
}

fn team() -> RuleSet {
    RuleSet::from_sources(
        &[("team", "[[rule]]\nid = \"team.known\"\nscore = 10\nwhen = '!in_list(headers.from.domain, \"known\")'\n")],
        &[("known", "partner.example\n")],
    )
}

fn own(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(n, t)| (n.to_string(), t.to_string())).collect()
}

const FROM_ANNA: &str = "From: Anna <anna@example.org>\r\nTo: b@example.org\r\nSubject: s\r\n\r\nhello\r\n";

#[test]
fn a_custom_rule_adds_its_points_and_is_marked_as_the_user_s() {
    let set = team().with_custom(
        &own(&[("mine", "[[rule]]\nid = \"mine.anna\"\ntitle = { en = \"Anna again\" }\nscore = 5\nwhen = 'in_list(headers.from.domain, \"watched\")'\n")]),
        &own(&[("watched", "example.org\n")]),
    );
    assert!(set.problems().is_empty(), "{:?}", set.problems());
    assert_eq!(set.custom(), 1);
    let verdict = set.evaluate(&facts_of(FROM_ANNA));
    assert_eq!(verdict.score, 15);
    let by_id = |id: &str| verdict.hits.iter().find(|h| h.id == id).unwrap();
    assert!(by_id("mine.anna").custom);
    assert!(!by_id("team.known").custom);
}

#[test]
fn a_custom_file_cannot_replace_a_team_rule_or_quiet_one_through_its_list() {
    let set = team().with_custom(
        // The team's rule, rewritten to be worth nothing...
        &own(&[("mine", "[[rule]]\nid = \"team.known\"\nscore = 0\nwhen = 'false'\n")]),
        // ...and the sender written into the list that would excuse them.
        &own(&[("known", "example.org\n")]),
    );
    assert_eq!(set.custom(), 0);
    assert!(set.problems().iter().any(|p| p.contains("custom/mine: rule `team.known` is already defined")), "{:?}", set.problems());
    assert!(set.problems().iter().any(|p| p.contains("custom/lists/known")), "{:?}", set.problems());
    assert_eq!(set.evaluate(&facts_of(FROM_ANNA)).score, 10, "the team's rule still holds, as it was");
}

#[test]
fn the_folder_is_read_as_packs_and_lists_and_nothing_else() {
    let dir = std::env::temp_dir().join("eml-analyzer-tests").join("custom-folder");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(pack::custom_sources(&dir), Default::default(), "no folder is no rules");

    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(dir.join("b.toml"), "[[rule]]\nid = \"mine.b\"\nscore = 1\nwhen = 'true'\n").unwrap();
    std::fs::write(dir.join("a.toml"), "[[rule]]\nid = \"mine.a\"\nscore = 2\nwhen = 'in_list(headers.from.domain, \"watched\")'\n").unwrap();
    std::fs::write(dir.join("lists/watched.txt"), "example.org\n").unwrap();
    std::fs::write(dir.join("README.txt"), "not a pack").unwrap();
    std::fs::write(dir.join("my rules.toml"), "[[rule]]\nid = \"mine.spaced\"\nscore = 1\nwhen = 'true'\n").unwrap();
    std::fs::write(dir.join("lists/notes.md"), "not a list").unwrap();

    let (packs, lists) = pack::custom_sources(&dir);
    assert_eq!(packs.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["a", "b"], "in a fixed order");
    assert_eq!(lists.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["watched"]);

    // On top of the built-in rules, every one of which is still there.
    let builtin = RuleSet::builtin().ids().len();
    let active = Active::builtin().with_custom((packs, lists));
    assert_eq!(active.rules.custom(), 2);
    assert_eq!(active.rules.ids().len(), builtin + 2);
    assert!(active.rules.problems().is_empty(), "{:?}", active.rules.problems());
    let verdict = active.rules.evaluate(&facts_of(FROM_ANNA));
    assert!(verdict.hits.iter().any(|h| h.id == "mine.a" && h.custom));
}

#[test]
fn a_score_a_custom_rule_had_a_part_in_says_so() {
    let mut a = scanned("custom_said", BENIGN);
    a.last_scan["scoring"]["rules"]["custom"] = json!(2);
    a.last_scan["scoring"]["triggers"] = json!([
        { "id": "mine.a", "title": { "en": "Mine" }, "pts": 5, "severity": "warning", "custom": true },
        { "id": "team.a", "title": { "en": "Theirs" }, "pts": 5, "severity": "warning", "custom": false },
    ]);
    let said = a.render_dashboard(false, false, "en").to_string();
    assert!(said.contains("+ 2 custom"), "{said}");
    assert!(said.contains("Mine (custom rule)"), "{said}");
    assert!(!said.contains("Theirs (custom rule)"), "{said}");
}

#[test]
fn the_rules_are_listed_and_lead_to_the_user_s_own() {
    let a = EmlAnalyzer::default();
    let said = a.rules_view("en");
    assert_eq!(said["modal"], json!("eml_rules"), "a pop-up over the start screen");
    let text = said.to_string();
    // Every built-in rule by its title, its points and its name.
    assert!(text.contains("SPF check failed") && text.contains("auth.spf"), "{text}");
    assert!(text.contains("custom_rules"), "{text}");
    // No folder for them here (no Limen to give one): the pop-up says so
    // rather than offering a field that leads nowhere.
    let custom = a.custom_view("en");
    assert_eq!(custom["modal"], json!("eml_custom_rules"));
    for lang in ["en", "uk"] {
        assert!(a.rules_view(lang).get("title").is_some() && a.custom_view(lang).get("title").is_some());
    }
}

#[test]
fn a_file_is_added_under_a_plain_name_and_taken_away_again() {
    let base = std::env::temp_dir().join("eml-analyzer-tests").join("custom-add");
    let _ = std::fs::remove_dir_all(&base);
    let (from, dir) = (base.join("downloads"), base.join("rules"));
    std::fs::create_dir_all(&from).unwrap();
    let put = |name: &str, text: &str| {
        std::fs::write(from.join(name), text).unwrap();
        from.join(name)
    };

    let pack_file = put("My Rules (v2).TOML", "[[rule]]\nid = \"mine.a\"\nscore = 2\nwhen = 'true'\n\n[[rule]]\nid = \"mine.b\"\nscore = 1\nwhen = 'true'\n");
    assert_eq!(pack::custom_add(&dir, &pack_file).unwrap(), "My_Rules__v2_.toml");
    let list_file = put("watched.txt", "# ours\nexample.org\n\nexample.net  # too\n");
    assert_eq!(pack::custom_add(&dir, &list_file).unwrap(), "watched.txt");

    let files = pack::custom_files(&dir);
    assert_eq!(files.len(), 2);
    assert_eq!((files[0].id.as_str(), files[0].pack, files[0].count), ("rules/My_Rules__v2_.toml", true, Some(2)));
    assert_eq!((files[1].id.as_str(), files[1].pack, files[1].count), ("lists/watched.txt", false, Some(2)));

    // What is not a pack or a list is turned away, and nothing is copied.
    for (name, text, why) in [
        ("notes.md", "hello", ".toml"),
        ("broken.toml", "[[rule", "not a rule pack"),
        ("empty.toml", "title = \"no rules here\"\n", "not a rule pack"),
    ] {
        let refused = pack::custom_add(&dir, &put(name, text)).unwrap_err();
        assert!(refused.contains(why), "{name}: {refused}");
    }
    assert!(pack::custom_add(&dir, &from.join("absent.toml")).is_err());
    assert_eq!(pack::custom_files(&dir).len(), 2);

    // Taken away by the name the list gave it — and by no other.
    for not_ours in ["rules/../../etc/passwd", "lists/../My_Rules__v2_.toml", "My_Rules__v2_.toml", "rules/x.txt", ""] {
        assert!(pack::custom_remove(&dir, not_ours).is_err(), "{not_ours:?}");
    }
    pack::custom_remove(&dir, "rules/My_Rules__v2_.toml").unwrap();
    pack::custom_remove(&dir, "lists/watched.txt").unwrap();
    assert!(pack::custom_files(&dir).is_empty());
}
