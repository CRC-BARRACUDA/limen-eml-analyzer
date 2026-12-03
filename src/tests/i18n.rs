//! Both languages say the same things, and neither leaks the other.

use super::*;

#[test]
fn ukrainian_covers_every_english_key() {
    let en = catalog_keys(include_str!("../../locales/en.toml"));
    let uk = catalog_keys(include_str!("../../locales/uk.toml"));
    let missing: Vec<&String> = en.iter().filter(|k| !uk.contains(k)).collect();
    assert!(missing.is_empty(), "Ukrainian is missing: {missing:?}");

    // `[module]` is the exception, and deliberately one-sided: it is the card's
    // name and description in the manager, read by the *host* rather than by
    // this module, and the host falls back to limen.toml for English. An entry
    // there would never be read.
    let extra: Vec<&String> = uk
        .iter()
        .filter(|k| !en.contains(k) && !k.starts_with("module."))
        .collect();
    assert!(extra.is_empty(), "Ukrainian defines what English does not: {extra:?}");
}

/// A key that resolves to itself is in no catalog at all — the fallback chain
/// is lang -> en -> the key, so that is how a typo surfaces.
#[test]
fn no_rendered_key_falls_through_to_itself() {
    let keys = catalog_keys(include_str!("../../locales/en.toml"));
    let a = scanned("i18n", &with_attachment("setup.exe", b"MZ", "spf=fail; dkim=fail"));
    let cold = EmlAnalyzer::default();
    for lang in ["en", "uk"] {
        for v in [
            a.idle_view(lang),
            a.render_simple_summary(lang),
            a.render_dashboard(true, false, lang),
            a.view_iocs(true, lang),
            a.view_atts(true, lang),
            cold.no_scan_view(lang),
        ] {
            let s = v.to_string();
            for k in &keys {
                assert!(
                    !s.contains(&format!(":\"{k}\"")),
                    "{lang}: key rendered instead of its translation: {k}"
                );
            }
        }
    }
}

/// The two strings the save path added — a cancelled dialog and an empty
/// analyzer — are as much a part of the interface as the views are.
#[test]
fn the_save_path_speaks_both_languages() {
    for k in ["errors.no_scan", "errors.fs_cancelled", "errors.fs_success"] {
        for lang in ["en", "uk"] {
            assert_ne!(catalog().tr(lang, k), k, "{lang}: {k}");
        }
    }
    assert_ne!(catalog().tr("uk", "errors.no_scan"), catalog().tr("en", "errors.no_scan"));
}

/// An attachment no rule held of still has something beside it, and that one
/// is this module's own to say. What a rule says about an attachment is the
/// rule's — see `risk.rs`, where every one of them is checked in both languages.
#[test]
fn an_unremarkable_attachment_is_called_ok_in_both_languages() {
    for lang in ["en", "uk"] {
        assert_ne!(catalog().tr(lang, "notes.ok"), "notes.ok", "{lang}");
    }
    let a = scanned("i18n_ok", &with_attachment("notes.txt", b"hello", "spf=pass; dkim=pass"));
    assert_eq!(a.last_scan["attachments"][0]["note"], json!({ "key": "notes.ok" }));
    assert!(a.view_atts(false, "en").to_string().contains("\"OK\""));
}

/// The screens say what a rule said in the reader's language, in English when
/// the rule has no such language, and never show the rule's own name where a
/// title was written.
#[test]
fn a_rule_is_read_out_in_the_language_of_the_screen() {
    let a = scanned("i18n_rule", &with_attachment("setup.exe", b"MZ", "spf=fail; dkim=fail"));
    let en = a.render_dashboard(false, false, "en").to_string();
    let uk = a.render_dashboard(false, false, "uk").to_string();
    assert!(en.contains("SPF check failed") && en.contains("Suspicious/executable attachments"), "{en}");
    assert!(uk.contains("Перевірка SPF не пройдена") && uk.contains("Підозрілі/виконувані вкладення"), "{uk}");
    assert!(!uk.contains("SPF check failed"), "{uk}");
    assert!(!en.contains("auth.spf") && !uk.contains("attachment.runs"));
    // A language no rule was written in gets English, not an empty line.
    let de = a.render_dashboard(false, false, "de").to_string();
    assert!(de.contains("SPF check failed"), "{de}");

    assert!(a.view_atts(false, "uk").to_string().contains("ПІДОЗРІЛО (Виконуваний файл)"));
    assert!(a.view_atts(false, "en").to_string().contains("SUSPICIOUS (Executable)"));
}

/// The manager's card, in Ukrainian. Without these the module sits in a
/// Ukrainian list introducing itself in English, which is how it shipped.
#[test]
fn the_card_speaks_ukrainian() {
    let uk = include_str!("../../locales/uk.toml");
    // The section, by its own line — a comment mentioning `[module]` is not it.
    let card: Vec<&str> = uk
        .lines()
        .skip_while(|l| l.trim() != "[module]")
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with('['))
        .collect();
    assert!(!card.is_empty(), "no [module] section — the card falls back to limen.toml");
    let card = card.join("\n");
    for field in ["title", "description"] {
        assert!(card.contains(&format!("{field} = ")), "the card has no {field}");
    }
    // ...and in Ukrainian, not a copy of the English left behind.
    assert!(
        card.contains('\u{456}') || card.contains('\u{430}'),
        "the card's text is not Ukrainian: {card}"
    );
}
