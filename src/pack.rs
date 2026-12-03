//! Where the rules come from: the ones this module is built with, or a
//! release of the rules the team signed.
//!
//! A release is one archive, `rules.zip`, and its detached OpenPGP signature,
//! `rules.zip.sig`. Inside the archive is the `rules/` folder as the rules
//! repository has it:
//!
//! ```text
//! rules/VERSION          1.4.0
//! rules/*.toml           the packs
//! rules/lists/*.txt      the lists they name
//! ```
//!
//! The two files are kept as they were downloaded and the signature is checked
//! again every time they are read — by Limen, against the team's keys built
//! into it. Nothing is unpacked to disk, so there is no folder of rules for
//! anybody to edit: a rule that runs here was either built in or signed.
//!
//! On top of either go the user's own rules, if they keep any
//! ([`custom_sources`]): files in a folder of theirs, unsigned, which add
//! rules and can take none away. Every screen that shows a score says how many
//! there are, and which of the rules that fired were theirs.
//!
//! A release takes the place of the built-in rules whole — that is what lets a
//! release retire a rule as well as add one — and only when it is newer than
//! they are. A module built later than the release it has installed goes back
//! to its own.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::rules::RuleSet;

/// A release's two files, as they are named on the release and kept on disk.
pub const ARCHIVE: &str = "rules.zip";
pub const SIGNATURE: &str = "rules.zip.sig";

/// Which release of the rules this module was built with.
const BUILTIN_VERSION: &str = include_str!("../rules/VERSION");

/// What an archive may hold: far more than rules need, far less than would
/// hurt to read into memory.
const MAX_ARCHIVE: u64 = 16 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;
const MAX_FILE: u64 = 2 * 1024 * 1024;

/// A release's number: `1.4.0`, `2026.12.3` — numbers with dots between, the
/// larger the newer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(Vec<u64>);

impl Version {
    pub fn parse(text: &str) -> Option<Version> {
        let text = text.trim();
        let text = text.strip_prefix('v').unwrap_or(text);
        let parts: Option<Vec<u64>> = text.split('.').map(|p| p.parse().ok()).collect();
        let mut parts = parts.filter(|p| !p.is_empty() && p.len() <= 4)?;
        // `1.4` and `1.4.0` are one release.
        while parts.len() > 1 && parts.last() == Some(&0) {
            parts.pop();
        }
        Some(Version(parts))
    }

    /// The rules this module is built with.
    pub fn builtin() -> Version {
        Version::parse(BUILTIN_VERSION).expect("rules/VERSION is a version")
    }
}

/// The rules of one release, read out of its archive.
pub struct Pack {
    pub version: Version,
    /// As its `VERSION` file writes it.
    pub version_text: String,
    packs: Vec<(String, String)>,
    lists: Vec<(String, String)>,
}

impl Pack {
    /// The rules, ready to be held against a message.
    pub fn rules(&self) -> RuleSet {
        fn borrowed(all: &[(String, String)]) -> Vec<(&str, &str)> {
            all.iter().map(|(n, t)| (n.as_str(), t.as_str())).collect()
        }
        RuleSet::from_sources(&borrowed(&self.packs), &borrowed(&self.lists))
    }
}

/// A pack's or a list's name: what the file is called, without its extension.
fn plain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Read a release's archive. Only `rules/VERSION`, `rules/*.toml` and
/// `rules/lists/*.txt` are looked at; whatever else is in it is passed over.
pub fn read(archive: &[u8]) -> Result<Pack, String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(|e| format!("not a zip archive: {e}"))?;
    if zip.len() > MAX_ENTRIES {
        return Err(format!("{} files in the archive, which is not a set of rules", zip.len()));
    }
    let mut version = None;
    let mut packs = Vec::new();
    let mut lists = Vec::new();
    for at in 0..zip.len() {
        let mut entry = zip.by_index(at).map_err(|e| match e {
            // This module reads archives; it does not carry a decompressor.
            zip::result::ZipError::UnsupportedArchive(_) => {
                "the archive is compressed: it has to be made without compression (`git archive --format=zip -0`)".to_string()
            }
            other => format!("the archive cannot be read: {other}"),
        })?;
        let name = entry.name().to_string();
        let Some(inside) = name.strip_prefix("rules/") else { continue };
        let kind = if inside == "VERSION" {
            None
        } else if let Some(pack) = inside.strip_suffix(".toml").filter(|n| plain_name(n)) {
            Some((true, pack.to_string()))
        } else if let Some(list) = inside.strip_prefix("lists/").and_then(|n| n.strip_suffix(".txt")).filter(|n| plain_name(n)) {
            Some((false, list.to_string()))
        } else {
            continue;
        };
        if entry.size() > MAX_FILE {
            return Err(format!("{name}: {} bytes, which is not a file of rules", entry.size()));
        }
        let mut bytes = Vec::new();
        (&mut entry).take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(|e| format!("{name}: {e}"))?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(format!("{name}: larger than it says it is"));
        }
        let text = String::from_utf8(bytes).map_err(|_| format!("{name}: not text"))?;
        match kind {
            None => version = Some(text.trim().to_string()),
            Some((true, pack)) => packs.push((pack, text)),
            Some((false, list)) => lists.push((list, text)),
        }
    }
    let version_text = version.ok_or("the archive has no rules/VERSION")?;
    let version = Version::parse(&version_text).ok_or_else(|| format!("rules/VERSION is not a version: {version_text:?}"))?;
    if packs.is_empty() {
        return Err("the archive has no rules in it".into());
    }
    // In a fixed order, whatever order the archive lists them in.
    packs.sort();
    lists.sort();
    Ok(Pack { version, version_text, packs, lists })
}

/// The user's own packs and lists, as `(name, text)`, each in a fixed order.
pub type Custom = (Vec<(String, String)>, Vec<(String, String)>);

/// The rules a message is held against, and where they are from.
pub struct Active {
    pub rules: RuleSet,
    pub version: String,
    /// Whose signature the release carries: the name of the team's key.
    /// `None`: the rules built into this module.
    pub signed_by: Option<String>,
    /// The user's own files these were built with — kept to tell when the
    /// folder has changed since.
    custom: Custom,
    /// The team's packs and lists these were built from, as text: what is
    /// written out when the user asks to see the rules.
    team: Custom,
}

impl Active {
    pub fn builtin() -> Active {
        let owned = |all: &[(&str, &str)]| all.iter().map(|(n, t)| (n.to_string(), t.to_string())).collect();
        Active {
            rules: RuleSet::builtin(),
            version: BUILTIN_VERSION.trim().to_string(),
            signed_by: None,
            custom: Custom::default(),
            team: (owned(&crate::rules::PACKS), owned(&crate::rules::LISTS)),
        }
    }

    /// Write the team's rules in use into `dir`, as files to read: the packs,
    /// the lists and the version, laid out as the rules repository has them.
    ///
    /// A copy, made afresh each time — the rules that run are the ones built
    /// in or signed, and nothing written here is ever read back.
    pub fn write_out(&self, dir: &Path) -> Result<(), String> {
        let said = |e: std::io::Error| format!("{}: {e}", dir.display());
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir.join("lists")).map_err(said)?;
        let from = match &self.signed_by {
            Some(who) => format!("signed by {who}"),
            None => "built into the module".to_string(),
        };
        let about = format!(
            "EML Analyzer rules {}, {from}.\r\n\r\n\
             This folder is a COPY, written for you to read. It is written again every\r\n\
             time you press \"Open rules\", and nothing in it is ever read back: editing\r\n\
             a file here changes nothing.\r\n\r\n\
             To add rules of your own, use \"Custom rules\" in the Rules window.\r\n\r\n\
             Цю теку записано лише для читання: зміни в ній нічого не змінюють.\r\n\
             Власні правила додаються через \"Власні правила\" у вікні правил.\r\n",
            self.version
        );
        std::fs::write(dir.join("READ-ME.txt"), about).map_err(said)?;
        std::fs::write(dir.join("VERSION"), format!("{}\n", self.version)).map_err(said)?;
        for (name, text) in &self.team.0 {
            std::fs::write(dir.join(format!("{name}.toml")), text).map_err(said)?;
        }
        for (name, text) in &self.team.1 {
            std::fs::write(dir.join("lists").join(format!("{name}.txt")), text).map_err(said)?;
        }
        Ok(())
    }

    /// A rule as it is written: the file it is in, its text — with the comment
    /// that stands over it — and the lists it names with how many entries
    /// each has. The team's rules are looked in first, then the user's.
    pub fn rule_text(&self, id: &str) -> Option<RuleText> {
        let packs = self.team.0.iter().map(|(n, t)| (format!("{n}.toml"), t)).chain(self.custom.0.iter().map(|(n, t)| (format!("custom/{n}.toml"), t)));
        for (file, text) in packs {
            let Some(text) = rule_blocks(text).into_iter().find(|block| {
                let named = toml::from_str::<toml::Value>(block).ok();
                named.as_ref().and_then(|v| v.get("rule")?.get(0)?.get("id")?.as_str()) == Some(id)
            }) else {
                continue;
            };
            let lists = self
                .team
                .1
                .iter()
                .chain(&self.custom.1)
                .filter(|(name, _)| text.contains(&format!("\"{name}\"")))
                .map(|(name, entries)| (name.clone(), list_len(entries)))
                .collect();
            return Some(RuleText { file, text, lists });
        }
        None
    }

    /// These rules with the user's own on top.
    pub fn with_custom(mut self, custom: Custom) -> Active {
        self.rules = self.rules.with_custom(&custom.0, &custom.1);
        self.custom = custom;
        self
    }
}

static ACTIVE: RwLock<Option<Arc<Active>>> = RwLock::new(None);

/// Where the user's own rules are kept, once it is known.
static CUSTOM_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// The user's own rules live in `dir`: `*.toml` packs, and `lists/*.txt`.
pub fn set_custom_dir(dir: PathBuf) {
    if let Ok(mut slot) = CUSTOM_DIR.write() {
        *slot = Some(dir);
    }
}

pub fn custom_dir() -> Option<PathBuf> {
    CUSTOM_DIR.read().ok().and_then(|d| d.clone())
}

/// The packs and lists in `dir`, as they are on disk now. A folder that is
/// not there, or a file that cannot be read as text, is nothing.
pub fn custom_sources(dir: &Path) -> Custom {
    let read = |dir: &Path, ext: &str| -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == ext))
            .filter(|p| p.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE))
            .filter_map(|p| {
                let stem = p.file_stem()?.to_str().filter(|s| plain_name(s))?.to_string();
                Some((stem, std::fs::read_to_string(&p).ok()?))
            })
            .take(MAX_ENTRIES)
            .collect();
        // In a fixed order, so which of two rules of one name is kept does
        // not depend on how the disk lists them.
        out.sort();
        out
    };
    (read(dir, "toml"), read(&dir.join("lists"), "txt"))
}

/// A rule as it is written (see [`Active::rule_text`]).
pub struct RuleText {
    pub file: String,
    pub text: String,
    /// The lists it names, and how many entries each holds.
    pub lists: Vec<(String, usize)>,
}

/// How many entries a list's text holds: lines that are not blank or comment.
fn list_len(text: &str) -> usize {
    text.lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()).count()
}

/// A pack's text cut into its rules: each from its `[[rule]]` to the next,
/// with the comment lines standing directly over it kept with it.
fn rule_blocks(pack: &str) -> Vec<String> {
    let mut blocks: Vec<Vec<&str>> = Vec::new();
    // Comment lines since the last line of substance: they belong to
    // whatever rule comes next.
    let mut over: Vec<&str> = Vec::new();
    let mut inside = false;
    for line in pack.lines() {
        let bare = line.trim();
        if bare == "[[rule]]" {
            let mut block = std::mem::take(&mut over);
            block.push(line);
            blocks.push(block);
            inside = true;
        } else if bare.starts_with('#') {
            over.push(line);
        } else if bare.is_empty() {
            // A gap parts a comment from the rule under it.
            if let (true, Some(block)) = (inside && !over.is_empty(), blocks.last_mut()) {
                block.append(&mut over);
            }
            over.clear();
        } else if inside {
            let block = blocks.last_mut().expect("inside a rule");
            block.append(&mut over);
            block.push(line);
        } else {
            over.clear();
        }
    }
    blocks.into_iter().map(|b| b.join("\n")).collect()
}

/// One of the user's files, as the list of them shows it.
#[derive(Debug, PartialEq)]
pub struct CustomFile {
    /// `rules/mine.toml` or `lists/watched.txt`: which file, for removing it.
    pub id: String,
    /// `mine.toml`
    pub name: String,
    /// A pack of rules; otherwise a list.
    pub pack: bool,
    /// How many rules, or entries, it holds. `None`: a pack that does not parse.
    pub count: Option<usize>,
}

/// How many `[[rule]]`s a pack's text holds, if it is a pack at all.
fn rules_in(text: &str) -> Option<usize> {
    let pack: toml::Value = toml::from_str(text).ok()?;
    Some(pack.get("rule")?.as_array()?.len())
}

/// The user's files in `dir`: the packs, then the lists.
pub fn custom_files(dir: &Path) -> Vec<CustomFile> {
    let (packs, lists) = custom_sources(dir);
    let packs = packs.into_iter().map(|(name, text)| CustomFile {
        id: format!("rules/{name}.toml"),
        name: format!("{name}.toml"),
        pack: true,
        count: rules_in(&text),
    });
    let lists = lists.into_iter().map(|(name, text)| CustomFile {
        id: format!("lists/{name}.txt"),
        name: format!("{name}.txt"),
        pack: false,
        count: Some(list_len(&text)),
    });
    packs.chain(lists).collect()
}

/// Copy the file at `source` into the user's rules in `dir`: a `.toml` as a
/// pack, a `.txt` as a list, under its own name made plain. One already there
/// under that name is replaced — that is how a rule is edited. Says what it
/// is now called.
pub fn custom_add(dir: &Path, source: &Path) -> Result<String, String> {
    let ext = source.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    let pack = match ext.as_deref() {
        Some("toml") => true,
        Some("txt") => false,
        _ => return Err("a rule pack is a .toml file and a list is a .txt file".into()),
    };
    let meta = std::fs::metadata(source).map_err(|e| format!("{}: {e}", source.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a file", source.display()));
    }
    if meta.len() > MAX_FILE {
        return Err(format!("{}: {} bytes, which is not a file of rules", source.display(), meta.len()));
    }
    let text = std::fs::read_to_string(source).map_err(|_| format!("{}: not a text file", source.display()))?;
    if pack && rules_in(&text).is_none() {
        return Err(format!("{}: not a rule pack — it has to parse as TOML and hold at least one [[rule]]", source.display()));
    }
    // The name is a file's name here and a pack's name in every message
    // about it: letters, digits, `_` and `-`.
    let stem: String = source
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '_' })
        .take(64)
        .collect();
    if !plain_name(&stem) {
        return Err(format!("{}: the file needs a name", source.display()));
    }
    let (folder, name) = if pack { (dir.to_path_buf(), format!("{stem}.toml")) } else { (dir.join("lists"), format!("{stem}.txt")) };
    std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let to = folder.join(&name);
    std::fs::write(&to, text).map_err(|e| format!("{}: {e}", to.display()))?;
    Ok(name)
}

/// Take one of the user's files away: `id` as [`custom_files`] names it.
pub fn custom_remove(dir: &Path, id: &str) -> Result<(), String> {
    let file = match id.split_once('/') {
        Some(("rules", name)) if name.strip_suffix(".toml").is_some_and(plain_name) => dir.join(name),
        Some(("lists", name)) if name.strip_suffix(".txt").is_some_and(plain_name) => dir.join("lists").join(name),
        _ => return Err(format!("{id}: not one of the custom files")),
    };
    std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))
}

/// Whether the user's folder holds something other than what the rules in use
/// were built with: a file added, taken away or edited.
pub fn custom_changed() -> bool {
    let Some(dir) = custom_dir() else { return false };
    custom_sources(&dir) != active().custom
}

/// The rules in use. Compiled once and kept: compiling them is the expensive
/// part.
pub fn active() -> Arc<Active> {
    if let Some(active) = ACTIVE.read().ok().and_then(|a| a.clone()) {
        return active;
    }
    let builtin = Arc::new(Active::builtin());
    if let Ok(mut slot) = ACTIVE.write() {
        return slot.get_or_insert(builtin).clone();
    }
    builtin
}

/// Use these rules from now on, with the user's own on top.
pub fn activate(rules: Active) {
    let rules = match custom_dir() {
        Some(dir) => rules.with_custom(custom_sources(&dir)),
        None => rules,
    };
    if let Ok(mut slot) = ACTIVE.write() {
        *slot = Some(Arc::new(rules));
    }
}

/// Where the rules in use are written out for the user to read: beside the
/// installed release, and as passing as it is.
pub fn shown(module_dir: &str) -> PathBuf {
    store(module_dir).join("in-use")
}

/// Where a release is kept: under `tools/` in the module's own folder, which
/// Limen leaves out of the module's digest and empties when the module is
/// updated — a new build starts from its own rules.
pub fn store(module_dir: &str) -> PathBuf {
    Path::new(module_dir).join("tools").join("rules")
}

/// The release kept in `dir`, if it is the team's and newer than the rules
/// built in. `verify` is Limen's check of a file against its signature, which
/// answers with the signing key's name.
///
/// `Ok(None)`: there is none, or the built-in rules are as new. `Err`: there
/// is one and it will not be used, and why — it stays where it is, and the
/// built-in rules go on being used.
pub fn installed(dir: &Path, verify: impl Fn(&str, &str) -> Result<String, String>) -> Result<Option<Active>, String> {
    let archive = dir.join(ARCHIVE);
    let signature = dir.join(SIGNATURE);
    if !archive.is_file() {
        return Ok(None);
    }
    if !signature.is_file() {
        return Err(format!("{} has no signature beside it", archive.display()));
    }
    checked(&archive, &signature, &Version::builtin(), verify)
}

/// A release's two files, wherever they are: verified first, read second, and
/// used only if newer than `than`.
pub fn checked(
    archive: &Path,
    signature: &Path,
    than: &Version,
    verify: impl Fn(&str, &str) -> Result<String, String>,
) -> Result<Option<Active>, String> {
    let size = std::fs::metadata(archive).map_err(|e| format!("{}: {e}", archive.display()))?.len();
    if size > MAX_ARCHIVE {
        return Err(format!("{}: {size} bytes, which is not a set of rules", archive.display()));
    }
    // The signature is of the bytes about to be read: read them once, and
    // have that very copy checked.
    let signed_by = verify(&archive.to_string_lossy(), &signature.to_string_lossy())?;
    let bytes = std::fs::read(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    if bytes.len() as u64 != size {
        return Err(format!("{}: changed while it was being checked", archive.display()));
    }
    let pack = read(&bytes)?;
    if pack.version <= *than {
        return Ok(None);
    }
    let rules = pack.rules();
    if rules.ids().is_empty() {
        let why = rules.problems().first().cloned().unwrap_or_default();
        return Err(format!("rules {}: none of them can be used by this module: {why}", pack.version_text));
    }
    Ok(Some(Active {
        rules,
        version: pack.version_text,
        signed_by: Some(signed_by),
        custom: Custom::default(),
        team: (pack.packs, pack.lists),
    }))
}
