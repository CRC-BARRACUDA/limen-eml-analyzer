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

/// The rules a message is held against, and where they are from.
pub struct Active {
    pub rules: RuleSet,
    pub version: String,
    /// Whose signature the release carries: the name of the team's key.
    /// `None`: the rules built into this module.
    pub signed_by: Option<String>,
}

impl Active {
    fn builtin() -> Active {
        Active { rules: RuleSet::builtin(), version: BUILTIN_VERSION.trim().to_string(), signed_by: None }
    }
}

static ACTIVE: RwLock<Option<Arc<Active>>> = RwLock::new(None);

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

/// Use these rules from now on.
pub fn activate(rules: Active) {
    if let Ok(mut slot) = ACTIVE.write() {
        *slot = Some(Arc::new(rules));
    }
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
    Ok(Some(Active { rules, version: pack.version_text, signed_by: Some(signed_by) }))
}
