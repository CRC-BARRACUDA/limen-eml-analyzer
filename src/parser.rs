//! Reading a message: its facts, and what the rules make of them.
//!
//! Nothing here decides anything. [`facts`] says what the message is, the
//! [`rules`] say what that is worth, and this puts the two together in the
//! shape the screens read.

use std::collections::BTreeMap;
use std::fs;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use limen_sdk_rust::{json, Value};
use mailparse::parse_mail;
use md5::{Digest, Md5};

use crate::rules::Hit;
use crate::{facts, headers, ioc, msg, pack};

pub fn parse(path: &str) -> Result<Value, String> {
    let content = fs::read(path).map_err(|e| format!("{}", e))?;
    // The hash is of the file as it is on disk, whatever it is.
    let eml_hash = hex::encode(Md5::digest(&content));
    // An Outlook message is read as the mail in it; anything else is the mail.
    let content = if msg::is_compound(&content) { msg::to_eml(&content)? } else { content };
    let mail = parse_mail(&content).map_err(|e| e.to_string())?;

    let facts = facts::gather(&mail);
    let active = pack::active();
    let verdict = active.rules.evaluate(&facts);

    // The destination of a cloaked link is the one thing the analyst has to be
    // able to read, so it goes in with the indicators as well as in the score.
    let mut iocs = ioc::extract(&facts.body.text);
    for link in facts.links.iter().filter(|l| !l.redirect.is_empty()) {
        iocs.push(format!("Redirect: {}", link.redirect));
    }
    iocs.sort();
    iocs.dedup();

    let attachments: Vec<Value> = facts
        .attachments
        .iter()
        .enumerate()
        .map(|(at, a)| {
            json!({
                "filename": a.name,
                "size": a.size,
                "hash": a.md5,
                "note": note_for(at, &verdict.hits),
                "body_b64": STANDARD.encode(&a.bytes),
            })
        })
        .collect();

    let triggers: Vec<Value> = verdict
        .hits
        .iter()
        .map(|h| json!({ "id": h.id, "title": h.title, "pts": h.pts, "severity": h.severity, "custom": h.custom }))
        .collect();

    Ok(json!({
        "eml_hash": eml_hash,
        "headers": headers::analyze(&mail),
        "scoring": {
            "score": verdict.score,
            "triggers": triggers,
            "problems": verdict.problems,
            // Which rules made this score: a report has to be able to say.
            "rules": { "version": active.version, "signed_by": active.signed_by, "custom": active.rules.custom() },
        },
        "iocs": iocs,
        "attachments": attachments,
    }))
}

/// What is written beside an attachment: what the weightiest rule that held of
/// it says, in every language that rule speaks — or that nothing did.
///
/// One note, not all of them: the cell is read at a glance, and the score
/// lists every rule that fired. Between two of the same weight the earlier
/// rule wins, which is the order they are written in.
fn note_for(at: usize, hits: &[Hit]) -> Value {
    let mut best: Option<(u32, &Hit, &str)> = None;
    for hit in hits {
        let Some(mark) = hit.marked.iter().find(|m| m.at == at) else {
            continue;
        };
        let each = hit.pts / hit.marked.len().max(1) as u32;
        if best.is_none_or(|(pts, _, _)| each > pts) {
            best = Some((each, hit, &mark.detail));
        }
    }
    let Some((_, hit, detail)) = best else {
        return json!({ "key": "notes.ok" });
    };
    let mut langs: Vec<&str> = hit.note.keys().chain(hit.title.keys()).map(String::as_str).collect();
    langs.push("en");
    let text: BTreeMap<&str, String> = langs.into_iter().map(|lang| (lang, hit.note_in(lang, detail))).collect();
    json!({ "text": text })
}

pub fn extract_strings(body: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut current = String::new();

    for &b in body {
        if b.is_ascii_graphic() || b == b' ' || b == b'\t' {
            current.push(b as char);
        } else {
            if current.len() >= 5 {
                strings.push(current.clone());
            }
            current.clear();
        }
    }
    if current.len() >= 5 {
        strings.push(current);
    }
    strings
}
