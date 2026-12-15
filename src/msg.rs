//! An Outlook message (`.msg`) read as the mail it holds.
//!
//! A `.msg` is not text: it is a compound file — a small file system — with
//! the message's headers, its text and each attachment in streams of their
//! own. Read as an `.eml` it shows its headers, which lie in it as plain
//! text, and nothing else: no body, no files, and so nothing for a rule to
//! find. That is a message called clean because it could not be read.
//!
//! So it is turned into the `.eml` it would have been — the headers the mail
//! servers wrote, the text, the files — and everything after reads that. A
//! message inside the message (a forward, attached) is opened too, and its
//! text and files put beside the outer one's.

use std::io::{Cursor, Read};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use encoding_rs::Encoding;

type File<'a> = cfb::CompoundFile<Cursor<&'a [u8]>>;

/// How every compound file starts.
const MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// The most one stream is read to, and the most streams looked at: a message,
/// not whatever a file claims to be.
const MAX_STREAM: u64 = 256 * 1024 * 1024;
const MAX_PARTS: usize = 500;
/// A message in a message in a message: this deep and no deeper.
const MAX_DEPTH: usize = 4;

const BOUNDARY: &str = "=_limen_msg_part_=";

/// The file is a compound file — which an `.eml` never is.
pub fn is_compound(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

/// What is gathered on the way through the message and the messages in it.
#[derive(Default)]
struct Parts {
    plain: Vec<String>,
    html: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
}

/// The message as an `.eml`: its transport headers, then its text and files
/// as MIME parts.
pub fn to_eml(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut file = cfb::CompoundFile::open(Cursor::new(bytes)).map_err(|e| format!("not an Outlook message: {e}"))?;
    if !file.exists("/__properties_version1.0") {
        return Err("not an Outlook message: a compound file of another kind (an old Office document?)".into());
    }
    let pages = Pages::of(&mut file, "", 32);
    let mut parts = Parts::default();
    gather(&mut file, "", &pages, 0, &mut parts);

    let mut out = headers(&mut file, &pages);
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str(&format!("Content-Type: multipart/mixed; boundary=\"{BOUNDARY}\"\r\n\r\n"));
    for (kind, texts) in [("plain", &parts.plain), ("html", &parts.html)] {
        for text in texts {
            out.push_str(&format!(
                "--{BOUNDARY}\r\nContent-Type: text/{kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            ));
            out.push_str(&wrapped(text.as_bytes()));
        }
    }
    for (name, data) in &parts.files {
        out.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename*=utf-8''{}\r\n\r\n",
            percent(name)
        ));
        out.push_str(&wrapped(data));
    }
    out.push_str(&format!("--{BOUNDARY}--\r\n"));
    Ok(out.into_bytes())
}

/// The text and the files of the message kept in `storage` ("" is the file
/// itself), and of any message attached to it.
fn gather(file: &mut File, storage: &str, pages: &Pages, depth: usize, parts: &mut Parts) {
    if let Some(text) = text(file, storage, "1000", pages).filter(|t| !t.trim().is_empty()) {
        parts.plain.push(text);
    }
    // The HTML is kept as bytes, in whatever the message was written in.
    let html = match stream(file, &format!("{storage}/__substg1.0_10130102")) {
        Some(bytes) => Some(pages.read(&bytes)),
        None => text(file, storage, "1013", pages),
    };
    if let Some(html) = html.filter(|t| !t.trim().is_empty()) {
        parts.html.push(html);
    }

    for attached in children(file, storage, "__attach_version1.0_#") {
        if parts.files.len() >= MAX_PARTS {
            break;
        }
        let at = format!("{storage}/{attached}");
        let name = ["3707", "3704", "3001"]
            .iter()
            .find_map(|id| text(file, &at, id, pages).filter(|n| !n.trim().is_empty()))
            .unwrap_or_else(|| "unknown".to_string());
        if let Some(data) = stream(file, &format!("{at}/__substg1.0_37010102")) {
            parts.files.push((name, data));
            continue;
        }
        // Not bytes but a storage: a message attached whole.
        let inner = format!("{at}/__substg1.0_3701000D");
        if depth < MAX_DEPTH && file.exists(format!("{inner}/__properties_version1.0")) {
            let pages = Pages::of(file, &inner, 24);
            gather(file, &inner, &pages, depth + 1, parts);
        } else {
            // Something this cannot open is still there, and is said to be.
            parts.files.push((name, Vec::new()));
        }
    }
}

/// The header lines of the message. What the mail servers wrote is kept
/// whole — every rule about who sent it reads that — less the lines about
/// the body, which is rebuilt here. A message that never crossed a server (a
/// draft, a sent item) has none, and is given the few its properties say.
fn headers(file: &mut File, pages: &Pages) -> String {
    let mut out = String::new();
    if let Some(transport) = text(file, "", "007D", pages) {
        let mut skipping = false;
        for (at, line) in transport.lines().enumerate() {
            if line.trim().is_empty() {
                break;
            }
            let continues = line.starts_with([' ', '\t']);
            if !continues {
                let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
                // "Microsoft Mail Internet Headers Version 2.0", on some.
                let banner = at == 0 && !line.contains(':');
                skipping = banner || matches!(name.as_str(), "content-type" | "content-transfer-encoding" | "mime-version");
            }
            if !skipping {
                out.push_str(line.trim_end_matches('\r'));
                out.push_str("\r\n");
            }
        }
    }
    let lower = out.to_ascii_lowercase();
    let has = |name: &str| lower.starts_with(name) || lower.contains(&format!("\n{name}"));
    let mut add = |name: &str, value: Option<String>| {
        if let Some(value) = value.map(|v| one_line(&v)).filter(|v| !v.is_empty()) {
            if !has(&format!("{}:", name.to_ascii_lowercase())) {
                out.push_str(&format!("{name}: {value}\r\n"));
            }
        }
    };
    let address = ["5D01", "0C1F", "0065"].iter().find_map(|id| text(file, "", id, pages).filter(|a| a.contains('@')));
    let sender = text(file, "", "0C1A", pages).or_else(|| text(file, "", "0042", pages));
    let from = match (sender, address) {
        (Some(name), Some(address)) => Some(format!("{} <{address}>", word(&name))),
        (None, Some(address)) => Some(address),
        (Some(name), None) => Some(word(&name)),
        (None, None) => None,
    };
    let to: Vec<String> = children(file, "", "__recip_version1.0_#")
        .iter()
        .filter_map(|r| {
            ["39FE", "3003"].iter().find_map(|id| text(file, &format!("/{r}"), id, pages).filter(|a| a.contains('@')))
        })
        .collect();
    let subject = text(file, "", "0037", pages).map(|s| word(&s));
    add("From", from);
    add("To", (!to.is_empty()).then(|| to.join(", ")));
    add("Subject", subject);
    out
}

/// The storages directly in `storage` whose names start with `prefix`, in
/// order.
fn children(file: &File, storage: &str, prefix: &str) -> Vec<String> {
    let at = if storage.is_empty() { "/" } else { storage };
    let Ok(entries) = file.read_storage(at) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter(|e| e.is_storage() && e.name().starts_with(prefix))
        .map(|e| e.name().to_string())
        .take(MAX_PARTS)
        .collect();
    names.sort();
    names
}

/// A whole stream, or nothing when it is not there or is not sane.
fn stream(file: &mut File, path: &str) -> Option<Vec<u8>> {
    if !file.is_stream(path) {
        return None;
    }
    let mut stream = file.open_stream(path).ok()?;
    if stream.len() > MAX_STREAM {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut stream).take(MAX_STREAM).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// A text property of the message in `storage`: as UTF-16 when it was saved
/// so, or as bytes in the message's own code page.
fn text(file: &mut File, storage: &str, id: &str, pages: &Pages) -> Option<String> {
    if let Some(wide) = stream(file, &format!("{storage}/__substg1.0_{id}001F")) {
        let units: Vec<u16> = wide.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return Some(String::from_utf16_lossy(&units).trim_end_matches('\0').to_string());
    }
    let narrow = stream(file, &format!("{storage}/__substg1.0_{id}001E"))?;
    Some(pages.read(&narrow).trim_end_matches('\0').to_string())
}

/// Which code page a message's byte strings are in.
///
/// The message says, twice, and cannot be believed: one that claims UTF-8 is
/// found holding Windows-1251. So bytes that are UTF-8 are read as UTF-8, and
/// bytes that are not are read in the page of the language the message was
/// written in, then in the page it names, then as Western European.
struct Pages {
    fallbacks: Vec<&'static Encoding>,
}

impl Pages {
    /// From the properties of the message in `storage`, whose table starts
    /// after `header` bytes: 32 for a file, 24 for a message inside one.
    fn of(file: &mut File, storage: &str, header: usize) -> Pages {
        let table = stream(file, &format!("{storage}/__properties_version1.0")).unwrap_or_default();
        let number = |tag: u32| {
            table.get(header..).unwrap_or_default().as_chunks::<16>().0.iter().find_map(|entry| {
                let found = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                (found == tag).then(|| u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]))
            })
        };
        let mut fallbacks = Vec::new();
        // The language it was written in, the page it names for its strings,
        // the page it names for its body.
        let named = [number(0x3FF1_0003).and_then(page_of_language), number(0x3FFD_0003), number(0x3FDE_0003)];
        for page in named.into_iter().flatten() {
            if let Some(encoding) = encoding_of(page).filter(|e| *e != encoding_rs::UTF_8) {
                if !fallbacks.contains(&encoding) {
                    fallbacks.push(encoding);
                }
            }
        }
        fallbacks.push(encoding_rs::WINDOWS_1252);
        Pages { fallbacks }
    }

    fn read(&self, bytes: &[u8]) -> String {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text.to_string();
        }
        let encoding = self.fallbacks.first().copied().unwrap_or(encoding_rs::WINDOWS_1252);
        encoding.decode_without_bom_handling(bytes).0.into_owned()
    }
}

/// The Windows code page a language's byte strings are written in, for the
/// languages that do not use the Western European one.
fn page_of_language(locale: u32) -> Option<u32> {
    Some(match locale & 0x3FF {
        0x02 | 0x19 | 0x22 | 0x23 | 0x2F | 0x3F | 0x40 | 0x50 => 1251, // bg ru uk be mk kk ky mn
        0x05 | 0x0E | 0x15 | 0x18 | 0x1B | 0x24 | 0x1C => 1250,        // cs hu pl ro sk sl sq
        0x08 => 1253,                                                  // el
        0x1F | 0x2C => 1254,                                           // tr az
        0x0D => 1255,                                                  // he
        0x01 | 0x29 | 0x20 => 1256,                                    // ar fa ur
        0x25..=0x27 => 1257,                                           // et lv lt
        0x2A => 1258,                                                  // vi
        0x1E => 874,                                                   // th
        0x11 => 932,                                                   // ja
        0x12 => 949,                                                   // ko
        _ => return None,
    })
}

fn encoding_of(page: u32) -> Option<&'static Encoding> {
    let label = match page {
        65001 => "utf-8".to_string(),
        874 | 1250..=1258 => format!("windows-{page}"),
        866 => "ibm866".to_string(),
        932 => "shift_jis".to_string(),
        936 => "gbk".to_string(),
        949 => "euc-kr".to_string(),
        950 => "big5".to_string(),
        20866 => "koi8-r".to_string(),
        21866 => "koi8-u".to_string(),
        28592..=28606 => format!("iso-8859-{}", page - 28590),
        _ => return None,
    };
    Encoding::for_label(label.as_bytes())
}

/// Base64 in lines a mail parser expects.
fn wrapped(bytes: &[u8]) -> String {
    let encoded = STANDARD.encode(bytes);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 4);
    for line in encoded.as_bytes().chunks(76) {
        // Base64 is ASCII, so any cut of it is text.
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// A name as a header parameter that can hold any character.
fn percent(name: &str) -> String {
    name.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Text as a header can carry it: as it is when it is plain, as an encoded
/// word when it is not.
fn word(text: &str) -> String {
    let text = one_line(text);
    if text.is_ascii() {
        text
    } else {
        // Short enough words that none has to be folded mid-character.
        let chars: Vec<char> = text.chars().collect();
        chars
            .chunks(20)
            .map(|c| format!("=?utf-8?B?{}?=", STANDARD.encode(c.iter().collect::<String>())))
            .collect::<Vec<_>>()
            .join("\r\n ")
    }
}

/// No line breaks: a property is one value, and a break in it would be a
/// header of its own.
fn one_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ").trim().to_string()
}
