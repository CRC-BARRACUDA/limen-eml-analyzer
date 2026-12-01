//! The rule engine: files in, points out.

use super::*;
use crate::facts::{self, Facts};
use crate::rules::RuleSet;

fn facts_of(content: &str) -> Facts {
    facts::gather(&mailparse::parse_mail(content.as_bytes()).expect("a message"))
}

const LISTS: [(&str, &str); 3] = [
    ("dangerous_ext", "# what runs on a double click\n.exe\n.LNK   # a shortcut\n\n.hta\n"),
    ("free_hosting", "firebasestorage.googleapis.com\nweb.app\n"),
    ("pressure", "зараз\nувага\nблокує\n"),
];

fn set(pack: &str) -> RuleSet {
    RuleSet::from_sources(&[("test", pack)], &LISTS)
}

fn ids(set: &RuleSet, facts: &Facts) -> Vec<String> {
    let verdict = set.evaluate(facts);
    assert!(verdict.problems.is_empty(), "{:?}", verdict.problems);
    verdict.hits.into_iter().map(|h| h.id).collect()
}

#[test]
fn a_rule_that_holds_gives_its_points_and_one_that_does_not_gives_none() {
    let set = set(r#"
schema = 1

[[rule]]
id = "auth.spf"
title = { en = "SPF check failed", uk = "Перевірку SPF не пройдено" }
score = 15
when = 'auth.spf != "pass"'

[[rule]]
id = "sender.reply_elsewhere"
score = 30
when = 'headers.reply_to.address != "" && headers.reply_to.domain != headers.from.domain'
"#);
    assert!(set.problems().is_empty(), "{:?}", set.problems());
    assert_eq!(set.ids(), vec!["auth.spf", "sender.reply_elsewhere"]);

    let lure = set.evaluate(&facts_of(&mailbox_lure()));
    assert_eq!(lure.hits.len(), 1);
    assert_eq!((lure.hits[0].id.as_str(), lure.hits[0].pts), ("sender.reply_elsewhere", 30));
    assert_eq!(lure.score, 30);

    assert!(ids(&set, &facts_of(BENIGN)).is_empty());

    let forged = set.evaluate(&facts_of(&with_attachment("a.txt", b"hello", "spf=fail")));
    assert_eq!(forged.score, 45);
    assert_eq!(forged.hits[0].title_in("uk"), "Перевірку SPF не пройдено");
    assert_eq!(forged.hits[0].title_in("de"), "SPF check failed", "English when the language is missing");
    assert_eq!(forged.hits[1].title_in("uk"), "sender.reply_elsewhere", "its own name when nobody titled it");
}

#[test]
fn a_rule_can_look_through_the_links_and_the_attachments() {
    let set = set(r#"
[[rule]]
id = "link.free_hosting_page"
score = 35
when = 'links.exists(l, host_in(l.host, "free_hosting") && l.ext == "html")'

[[rule]]
id = "attachment.runs"
score = 40
when = 'attachments.exists(a, ends_any(a.name, "dangerous_ext"))'

[[rule]]
id = "attachment.double"
score = 100
when = 'attachments.exists(a, size(a.exts) > 1 && in_list("." + a.ext, "dangerous_ext"))'
"#);
    assert_eq!(ids(&set, &facts_of(&mailbox_lure())), vec!["link.free_hosting_page"]);
    assert_eq!(
        ids(&set, &facts_of(&with_attachment("Invoice.pdf.EXE", b"MZ", "spf=pass"))),
        vec!["attachment.runs", "attachment.double"]
    );
    assert_eq!(ids(&set, &facts_of(&with_attachment("shortcut.lnk", b"L", "spf=pass"))), vec!["attachment.runs"]);
    assert!(ids(&set, &facts_of(&with_attachment("notes.txt", b"hi", "spf=pass"))).is_empty());
}

#[test]
fn a_host_is_in_a_list_as_itself_or_as_a_subdomain_and_not_as_a_lookalike() {
    let set = set(r#"
[[rule]]
id = "hosted"
score = 1
when = 'links.exists(l, host_in(l.host, "free_hosting"))'
"#);
    let with_link = |url: &str| {
        facts_of(&format!(
            "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nContent-Type: text/html\r\n\r\n<a href=\"{url}\">x</a>\r\n"
        ))
    };
    assert_eq!(ids(&set, &with_link("https://web.app/x")).len(), 1);
    assert_eq!(ids(&set, &with_link("https://my-login.WEB.app/x")).len(), 1, "a subdomain, in any case");
    assert!(ids(&set, &with_link("https://notweb.app/x")).is_empty(), "another name that ends the same");
    assert!(ids(&set, &with_link("https://web.app.example/x")).is_empty());
}

#[test]
fn points_can_be_so_many_for_each_thing_counted() {
    let set = set(r#"
[[rule]]
id = "text.pressure"
score = { each = 2, of = 'count_any(headers.subject, "pressure") + count_any(body.visible, "pressure")' }

[[rule]]
id = "text.pressure_capped"
score = { each = 10, of = 'count_any(body.visible, "pressure")', max = 15 }

[[rule]]
id = "text.pressure_in_html_only"
when = 'body.html_only'
score = { each = 1, of = 'count_any(body.visible, "pressure")' }
"#);
    assert!(set.problems().is_empty(), "{:?}", set.problems());
    let verdict = set.evaluate(&facts_of(&mailbox_lure()));
    let pts = |id: &str| verdict.hits.iter().find(|h| h.id == id).map(|h| h.pts);
    // The subject says "зараз"; the text says all three.
    assert_eq!(pts("text.pressure"), Some(8));
    assert_eq!(pts("text.pressure_capped"), Some(15));
    assert_eq!(pts("text.pressure_in_html_only"), Some(3));
    // Nothing counted is nothing fired, not a hit worth no points.
    assert!(ids(&set, &facts_of(BENIGN)).is_empty());
}

#[test]
fn the_score_stops_at_a_hundred() {
    let set = set(r#"
[[rule]]
id = "a"
score = 70
when = 'true'

[[rule]]
id = "b"
score = 70
when = 'true'
"#);
    let verdict = set.evaluate(&facts_of(BENIGN));
    assert_eq!(verdict.score, 100);
    assert_eq!(verdict.hits.iter().map(|h| h.pts).sum::<u32>(), 140, "each rule still says what it gave");
}

#[test]
fn a_rule_is_critical_from_fifty_points_unless_it_says_otherwise() {
    let set = set(r#"
[[rule]]
id = "small"
score = 20
when = 'true'

[[rule]]
id = "large"
score = 50
when = 'true'

[[rule]]
id = "small_but_grave"
score = 5
severity = "critical"
when = 'true'
"#);
    let verdict = set.evaluate(&facts_of(BENIGN));
    let severity: Vec<&str> = verdict.hits.iter().map(|h| h.severity.as_str()).collect();
    assert_eq!(severity, vec!["warning", "critical", "critical"]);
}

#[test]
fn text_is_compared_in_any_alphabet_and_an_address_is_found_however_it_is_hidden() {
    let set = set(r#"
[[rule]]
id = "upper"
score = 1
when = 'lower("УВАГА: Zimbra").contains("увага: zimbra")'

[[rule]]
id = "same_org"
score = 1
when = 'registrable("mail.oda.example.gov.ua") == "example.gov.ua" && registrable("a.b.example.org") == "example.org"'

[[rule]]
id = "carried"
score = 1
when = 'carries("id=Y2xlcmtAb2RhLmV4YW1wbGUuZ292LnVh", headers.to.address) && !carries("id=123", headers.to.address)'
"#);
    assert_eq!(ids(&set, &facts_of(&mailbox_lure())), vec!["upper", "same_org", "carried"]);
}

#[test]
fn a_broken_rule_is_left_out_and_said_to_be_and_the_rest_still_run() {
    let set = set(r#"
[[rule]]
id = "good"
score = 10
when = 'auth.spf == "pass"'

[[rule]]
id = "does_not_parse"
score = 10
when = 'auth.spf == '

[[rule]]
id = "no_condition"
score = 10

[[rule]]
id = "odd_severity"
score = 10
severity = "terrible"
when = 'true'

[[rule]]
id = "good"
score = 99
when = 'true'
"#);
    assert_eq!(set.ids(), vec!["good"]);
    let problems = set.problems().join("\n");
    for what in ["does_not_parse", "no_condition", "odd_severity", "`good` is already defined"] {
        assert!(problems.contains(what), "{what} in:\n{problems}");
    }
    let verdict = set.evaluate(&facts_of(BENIGN));
    assert_eq!(verdict.score, 10, "the first of two rules of one name is the one kept");
    assert_eq!(verdict.problems.len(), 4, "and the verdict carries what was wrong with the files");
}

#[test]
fn a_rule_that_fails_on_a_message_does_not_fire_and_says_why() {
    let set = set(r#"
[[rule]]
id = "no_such_list"
score = 10
when = 'in_list(headers.from.domain, "nobody_made_this")'

[[rule]]
id = "no_such_fact"
score = 10
when = 'headers.sender_mood == "bad"'

[[rule]]
id = "not_a_yes_or_no"
score = 10
when = 'headers.subject'

[[rule]]
id = "not_a_count"
score = { each = 2, of = 'headers.subject' }

[[rule]]
id = "fine"
score = 7
when = 'true'
"#);
    assert!(set.problems().is_empty(), "they all parse: {:?}", set.problems());
    let verdict = set.evaluate(&facts_of(BENIGN));
    assert_eq!(verdict.hits.len(), 1);
    assert_eq!(verdict.score, 7);
    let problems = verdict.problems.join("\n");
    assert!(problems.contains("there is no list `nobody_made_this`"), "{problems}");
    for id in ["no_such_fact", "not_a_yes_or_no", "not_a_count"] {
        assert!(problems.contains(id), "{id} in:\n{problems}");
    }
}

#[test]
fn a_pack_that_is_not_toml_or_is_from_the_future_is_set_aside_whole() {
    let set = RuleSet::from_sources(
        &[
            ("broken", "[[rule]\nid = "),
            ("newer", "schema = 99\n\n[[rule]]\nid = \"x\"\nscore = 1\nwhen = 'true'\n"),
            ("ours", "schema = 1\n\n[[rule]]\nid = \"y\"\nscore = 1\nwhen = 'true'\n"),
        ],
        &LISTS,
    );
    assert_eq!(set.ids(), vec!["y"]);
    let problems = set.problems().join("\n");
    assert!(problems.contains("broken:"), "{problems}");
    assert!(problems.contains("newer: written for facts schema 99"), "{problems}");
}

#[test]
fn a_condition_cannot_run_for_ever() {
    // Four thousand strings, each asked about four thousand strings.
    let body: Vec<u8> = (0..4000).flat_map(|i| format!("string-number-{i}\0").into_bytes()).collect();
    let set = set(r#"
[[rule]]
id = "quadratic"
score = 1
when = 'attachments.all(a, a.strings.all(s, a.strings.all(t, s != t + "x")))'
"#);
    let started = std::time::Instant::now();
    let verdict = set.evaluate(&facts_of(&with_attachment("blob.bin", &body, "spf=pass")));
    assert!(verdict.hits.is_empty());
    assert!(verdict.problems.iter().any(|p| p.contains("quadratic")), "{:?}", verdict.problems);
    assert!(started.elapsed().as_secs() < 5, "stopped by the budget, not by finishing");
}

#[test]
fn rules_and_lists_are_read_from_a_folder_on_top_of_those_built_in() {
    let dir = std::env::temp_dir().join("eml-analyzer-tests").join("rules-folder");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    std::fs::write(dir.join("lists/free_hosting.txt"), "pages.dev\n").unwrap();
    std::fs::write(dir.join("lists/mine.txt"), "university.example\n").unwrap();
    std::fs::write(
        dir.join("local.toml"),
        "[[rule]]\nid = \"mine.sender\"\nscore = 5\nwhen = 'in_list(headers.from.domain, \"mine\")'\n\n\
         [[rule]]\nid = \"hosted\"\nscore = 99\nwhen = 'true'\n",
    )
    .unwrap();
    std::fs::write(dir.join("notes.md"), "not a pack").unwrap();

    let set = set("[[rule]]\nid = \"hosted\"\nscore = 1\nwhen = 'links.exists(l, host_in(l.host, \"free_hosting\"))'\n")
        .with_dir(&dir);
    assert_eq!(set.ids(), vec!["hosted", "mine.sender"]);
    assert!(set.problems().iter().any(|p| p.contains("local: rule `hosted` is already defined")));

    let verdict = set.evaluate(&facts_of(&mailbox_lure()));
    assert_eq!(verdict.score, 6, "the built-in rule was not replaced, and the folder's own was added");

    // A list of the same name is added to, not replaced.
    let on_pages = facts_of(
        "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nContent-Type: text/html\r\n\r\n<a href=\"https://x.pages.dev/\">x</a>\r\n",
    );
    assert_eq!(set.evaluate(&on_pages).score, 1);

    // A folder that is not there changes nothing.
    let same = set.with_dir(&dir.join("absent"));
    assert_eq!(same.ids(), vec!["hosted", "mine.sender"]);
}
