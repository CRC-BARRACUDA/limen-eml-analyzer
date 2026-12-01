//! What a message *is*, with no opinion about it.
//!
//! Everything a rule may ask about is gathered here once, as plain data: who it
//! says it is from, where its links go, what its attachments are called and
//! what is inside them. Nothing in this file decides that anything is bad —
//! which extension is dangerous, which host is suspicious and how many points
//! either is worth are questions for the rules, and the rules are files that
//! can change without this one being rebuilt.
//!
//! So the test for whether something belongs here is whether it would still be
//! true of the message if every rule were deleted. "The attachment is a zip
//! with the encrypted bit set" is; "the attachment is suspicious" is not.

use std::io::Cursor;

use mailparse::{DispositionType, MailHeaderMap, ParsedMail};
use md5::{Digest, Md5};
use regex::Regex;
use serde::Serialize;

use crate::{ioc, links, parser};

/// The version of this shape. A pack of rules says which one it was written
/// for, and a module older than that leaves the pack alone rather than
/// evaluate it against fields it does not have.
pub const SCHEMA: u32 = 1;

/// How many strings are kept from one attachment, and how long each may be.
/// They are there to be searched for a file name or a link, not to be a copy
/// of the file.
const MAX_STRINGS: usize = 4000;
const MAX_STRING_LEN: usize = 400;

#[derive(Serialize, Default, Debug, Clone)]
pub struct Facts {
    pub headers: Headers,
    pub auth: Auth,
    pub filters: Filters,
    pub body: Body,
    pub links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub iocs: Iocs,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Headers {
    pub subject: String,
    pub from: Mailbox,
    pub reply_to: Mailbox,
    pub to: Mailbox,
    pub return_path: Mailbox,
    pub message_id: String,
}

/// One address header, whole and taken apart.
#[derive(Serialize, Default, Debug, Clone)]
pub struct Mailbox {
    /// The header as it was written, decoded.
    pub raw: String,
    /// What is shown as the sender's name.
    pub name: String,
    /// `user@host`, lower case.
    pub address: String,
    /// Before the `@`.
    pub local: String,
    /// After it.
    pub domain: String,
    /// The part before the `@` is itself written as a domain:
    /// `cert.gov.ua@notify.example`.
    pub local_has_domain: bool,
}

/// What the receiving server concluded: `pass`, `fail`, `softfail`, … or
/// `none` when it said nothing.
#[derive(Serialize, Default, Debug, Clone)]
pub struct Auth {
    pub spf: String,
    pub dkim: String,
    pub dmarc: String,
}

/// What the receiving server's own spam filter wrote into the message.
#[derive(Serialize, Default, Debug, Clone)]
pub struct Filters {
    /// The names of the tests that fired: `RBL_SPAMHAUS_CSS`, `MIME_HTML_ONLY`.
    pub symbols: Vec<String>,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Body {
    /// Every readable part, as it was written, one after another.
    pub text: String,
    /// The same with HTML reduced to what a reader sees.
    pub visible: String,
    pub parts: Vec<Part>,
    /// There is HTML and no plain text beside it.
    pub html_only: bool,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Part {
    /// `plain` or `html`.
    pub kind: String,
    /// As written: for HTML, the markup.
    pub text: String,
    /// What a reader sees.
    pub visible: String,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Link {
    pub url: String,
    pub host: String,
    /// The registrable part of the host: `mail.example.co.uk` → `example.co.uk`.
    pub domain: String,
    pub path: String,
    /// The extension of the last path segment, without the dot.
    pub ext: String,
    pub query: String,
    pub fragment: String,
    /// What the reader is shown in place of the address. Empty for a link
    /// lifted out of plain text.
    pub text: String,
    /// The host the shown text names, when the text is itself an address.
    pub text_host: String,
    /// Another destination carried inside this one, or empty.
    pub redirect: String,
    /// `anchor` for an `<a href>`, `text` for an address in plain text, `pdf`
    /// for a link object inside an attached PDF.
    pub source: String,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Attachment {
    pub name: String,
    /// Lower case, as rules compare it.
    pub lower: String,
    /// The last extension, without the dot.
    pub ext: String,
    /// Every extension after the first dot: `a.pdf.exe` → `pdf`, `exe`.
    pub exts: Vec<String>,
    pub size: usize,
    pub md5: String,
    /// It opens as a zip — which every modern Office document does.
    pub is_zip: bool,
    /// A zip whose first entry is marked encrypted.
    pub encrypted: bool,
    /// The names inside it, lower case, when it opens as a zip.
    pub inner: Vec<String>,
    /// The readable runs of bytes in it.
    pub strings: Vec<String>,
    /// What the link objects in it point at, when it is a PDF.
    pub links: Vec<Link>,
    /// The file itself — for saving and for hashing, not for the rules.
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Iocs {
    pub ips: Vec<String>,
    pub urls: Vec<String>,
    pub emails: Vec<String>,
    /// `BTC: …`, `ETH: …`, `XMR: …`.
    pub wallets: Vec<String>,
}

/// Read everything a rule may ask about out of a parsed message.
pub fn gather(mail: &ParsedMail) -> Facts {
    let header = |name: &str| mail.headers.get_first_value(name).unwrap_or_default();
    let mut facts = Facts {
        headers: Headers {
            subject: header("Subject"),
            from: mailbox(&header("From")),
            reply_to: mailbox(&header("Reply-To")),
            to: mailbox(&header("To")),
            return_path: mailbox(&header("Return-Path")),
            message_id: header("Message-ID"),
        },
        auth: auth(&header("Authentication-Results")),
        filters: Filters {
            symbols: filter_symbols(&[header("X-Spamd-Result"), header("X-Spam-Status")]),
        },
        ..Default::default()
    };
    walk(mail, &mut facts);

    facts.body.html_only = facts.body.parts.iter().any(|p| p.kind == "html")
        && !facts.body.parts.iter().any(|p| p.kind == "plain");
    for found in ioc::extract(&facts.body.text) {
        let (kind, value) = ioc::parts(&found);
        match kind {
            "IP" => facts.iocs.ips.push(value.to_string()),
            "URL" => facts.iocs.urls.push(value.to_string()),
            "Email" => facts.iocs.emails.push(value.to_string()),
            "BTC" | "ETH" | "XMR" => facts.iocs.wallets.push(found.clone()),
            _ => {}
        }
    }
    facts
}

fn walk(part: &ParsedMail, facts: &mut Facts) {
    let disposition = part.get_content_disposition();
    let name = disposition
        .params
        .get("filename")
        .or_else(|| part.ctype.params.get("name"))
        .cloned();
    let is_attachment = disposition.disposition == DispositionType::Attachment || name.is_some();
    let mime = part.ctype.mimetype.as_str();

    if is_attachment && !mime.starts_with("multipart/") {
        let bytes = part.get_body_raw().unwrap_or_default();
        facts
            .attachments
            .push(attachment(name.unwrap_or_else(|| "unknown".to_string()), &bytes));
    } else if mime == "text/plain" || mime == "text/html" {
        if let Ok(text) = part.get_body() {
            let html = mime == "text/html";
            let visible = if html { visible_text(&text) } else { text.clone() };
            if html {
                facts.links.extend(anchors(&text));
            } else {
                facts.links.extend(bare_links(&text));
            }
            facts.body.text.push_str(&text);
            facts.body.text.push('\n');
            facts.body.visible.push_str(&visible);
            facts.body.visible.push('\n');
            facts.body.parts.push(Part {
                kind: if html { "html" } else { "plain" }.to_string(),
                text,
                visible,
            });
        }
    }
    for sub in &part.subparts {
        walk(sub, facts);
    }
}

/// Take an address header apart.
pub fn mailbox(raw: &str) -> Mailbox {
    let raw = raw.trim();
    if raw.is_empty() {
        return Mailbox::default();
    }
    let address = links::bare_address(raw);
    // The name is whatever stands before the angle bracket, without the quotes
    // a mail client wraps it in.
    let name = match raw.find('<') {
        Some(at) => raw[..at].trim().trim_matches('"').trim().to_string(),
        None => String::new(),
    };
    let (local, domain) = match address.rsplit_once('@') {
        Some((l, d)) => (l.to_string(), d.to_string()),
        None => (String::new(), String::new()),
    };
    Mailbox {
        local_has_domain: links::domain_in_local_part(raw),
        raw: raw.to_string(),
        name,
        address,
        local,
        domain,
    }
}

fn auth(header: &str) -> Auth {
    let lower = header.to_lowercase();
    let result = |what: &str| {
        Regex::new(&format!(r"\b{what}=([a-z]+)"))
            .ok()
            .and_then(|re| re.captures(&lower).map(|c| c[1].to_string()))
            .unwrap_or_else(|| "none".to_string())
    };
    Auth {
        spf: result("spf"),
        dkim: result("dkim"),
        dmarc: result("dmarc"),
    }
}

/// The names of the tests a spam filter says fired, from whichever of its
/// headers the message carries: Rspamd writes `NAME(1.50)[detail]`,
/// SpamAssassin `tests=[NAME=1.5, …]`.
fn filter_symbols(headers: &[String]) -> Vec<String> {
    let Ok(re) = Regex::new(r"\b([A-Z][A-Z0-9_]{3,})(?:\(|=)") else {
        return Vec::new();
    };
    let mut out: Vec<String> = headers
        .iter()
        .flat_map(|h| re.captures_iter(h).map(|c| c[1].to_string()).collect::<Vec<_>>())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn attachment(name: String, bytes: &[u8]) -> Attachment {
    let lower = name.to_lowercase();
    let exts: Vec<String> = lower.split('.').skip(1).map(str::to_string).collect();
    let is_pdf = lower.ends_with(".pdf") || bytes.starts_with(b"%PDF");
    let looks_zip = bytes.len() > 6 && bytes[0..4] == [0x50, 0x4B, 0x03, 0x04];
    let mut inner = Vec::new();
    if looks_zip {
        if let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) {
            for i in 0..archive.len() {
                // `by_index_raw`: the name is wanted, not the contents, and an
                // encrypted entry has a name all the same.
                if let Ok(file) = archive.by_index_raw(i) {
                    inner.push(file.name().to_lowercase());
                }
            }
        }
    }
    let strings: Vec<String> = parser::extract_strings(bytes)
        .into_iter()
        .take(MAX_STRINGS)
        .map(|s| s.chars().take(MAX_STRING_LEN).collect())
        .collect();
    let links = if is_pdf {
        pdf_uris(&strings).iter().map(|u| link(u, "", "pdf")).collect()
    } else {
        Vec::new()
    };
    Attachment {
        ext: exts.last().cloned().unwrap_or_default(),
        exts,
        size: bytes.len(),
        md5: hex::encode(Md5::digest(bytes)),
        is_zip: looks_zip,
        encrypted: looks_zip && (bytes[6] & 1) != 0,
        inner,
        strings,
        links,
        lower,
        name,
        bytes: bytes.to_vec(),
    }
}

/// The addresses a PDF's link objects point at.
fn pdf_uris(strings: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in strings {
        let lower = s.to_lowercase();
        if !lower.contains("/uri") {
            continue;
        }
        for (start, _) in lower.match_indices("http") {
            let url: String = lower[start..]
                .chars()
                .take_while(|c| !c.is_whitespace() && !matches!(c, ')' | '>' | '"' | '\''))
                .collect();
            if url.starts_with("http://") || url.starts_with("https://") {
                out.push(url);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every `<a href>` in a piece of HTML, with what it shows.
fn anchors(html: &str) -> Vec<Link> {
    let (Ok(anchor), Ok(href)) = (
        Regex::new(r"(?is)<a\b([^>]*)>(.*?)</a>"),
        Regex::new(r#"(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#),
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in anchor.captures_iter(html) {
        let Some(h) = href.captures(&a[1]) else { continue };
        let url = h.get(1).or(h.get(2)).or(h.get(3)).map_or("", |m| m.as_str());
        let url = unescape(url.trim());
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        let text = visible_text(&a[2]).trim().to_string();
        out.push(link(&url, &text, "anchor"));
    }
    out
}

/// Addresses written out in plain text.
fn bare_links(text: &str) -> Vec<Link> {
    let Ok(re) = Regex::new("https?://[^\\s/$.?#][^\\s\"'<>)]*") else {
        return Vec::new();
    };
    re.find_iter(text).map(|m| link(m.as_str(), "", "text")).collect()
}

fn link(url: &str, text: &str, source: &str) -> Link {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let (before_fragment, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (before_query, query) = before_fragment.split_once('?').unwrap_or((before_fragment, ""));
    let (authority, path) = match before_query.find('/') {
        Some(at) => (&before_query[..at], &before_query[at..]),
        None => (before_query, ""),
    };
    // `user:pass@host:port` → `host`.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host).trim_end_matches('.').to_lowercase();
    let last = path.rsplit('/').next().unwrap_or("");
    let ext = match last.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) => {
            ext.to_lowercase()
        }
        _ => String::new(),
    };
    // What the text names, when the text is itself an address — the oldest
    // trick there is: show one, link another.
    let shown = text.trim().to_lowercase();
    let text_host = if shown.starts_with("http://") || shown.starts_with("https://") {
        let rest = shown.split_once("://").map_or("", |(_, r)| r);
        rest.split(['/', '?', '#']).next().unwrap_or("").to_string()
    } else {
        String::new()
    };
    Link {
        domain: links::registrable(&host),
        host,
        path: path.to_string(),
        ext,
        query: query.to_string(),
        fragment: fragment.to_string(),
        text: text.to_string(),
        text_host,
        redirect: links::redirect_target(url).unwrap_or_default(),
        source: source.to_string(),
        url: url.to_string(),
    }
}

/// HTML as a reader sees it: no markup, no styles, the entities read out.
pub fn visible_text(html: &str) -> String {
    let mut text = html.to_string();
    for pattern in [r"(?is)<(style|script|head)\b.*?</(style|script|head)>", r"(?s)<!--.*?-->"] {
        if let Ok(re) = Regex::new(pattern) {
            text = re.replace_all(&text, " ").into_owned();
        }
    }
    if let Ok(re) = Regex::new(r"(?s)<[^>]*>") {
        text = re.replace_all(&text, " ").into_owned();
    }
    let text = unescape(&text);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The handful of entities mail actually uses, and the numeric ones.
fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let Ok(re) = Regex::new(r"&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z]{2,8});") else {
        return s.to_string();
    };
    re.replace_all(s, |c: &regex::Captures| {
        let name = &c[1];
        let code = if let Some(hex) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
            u32::from_str_radix(hex, 16).ok()
        } else if let Some(dec) = name.strip_prefix('#') {
            dec.parse().ok()
        } else {
            match name {
                "amp" => Some('&' as u32),
                "lt" => Some('<' as u32),
                "gt" => Some('>' as u32),
                "quot" => Some('"' as u32),
                "apos" => Some('\'' as u32),
                "nbsp" => Some(' ' as u32),
                _ => None,
            }
        };
        match code.and_then(char::from_u32) {
            Some(ch) => ch.to_string(),
            None => c[0].to_string(),
        }
    })
    .into_owned()
}
