//! Fetching a newer release of the rules, when the user asks for one.
//!
//! The rules live in a repository of their own. Its latest release — a tag,
//! with `rules.zip` and `rules.zip.sig` attached — is downloaded with the
//! system's curl, as Limen's own requests go, into a folder beside the
//! installed release. There it is checked exactly as an installed one is
//! ([`pack::checked`]): the team's signature first, by Limen, and only then is
//! it opened. It takes the installed release's place only if it is newer than
//! the rules in use, so an old release — signed once, and so signed for ever —
//! cannot be handed back to take a newer rule away.
//!
//! Nothing here runs unasked: opening a message never reaches the network.

use std::path::Path;

use crate::pack::{self, Active, Version};

/// Where the rules are released.
pub const REPOSITORY: &str = "CRC-BARRACUDA/eml-analyzer-rules";

/// One of the latest release's files. GitHub answers this with a redirect to
/// where the file is kept.
pub fn address(file: &str) -> String {
    format!("https://github.com/{REPOSITORY}/releases/latest/download/{file}")
}

/// What asking for an update came to.
pub enum Outcome {
    /// A newer release, installed and ready to be used.
    Updated(Active),
    /// The latest release is not newer than the rules in use.
    Current,
}

/// Download the latest release into `store` and install it if it is the
/// team's and newer than `in_use`. `fetch` gets an address into a file;
/// `verify` is Limen's check of a file against its signature.
///
/// On any error the installed release, if there is one, is as it was.
pub fn update(
    store: &Path,
    in_use: &Version,
    fetch: impl Fn(&str, &Path) -> Result<(), String>,
    verify: impl Fn(&str, &str) -> Result<String, String>,
) -> Result<Outcome, String> {
    let incoming = store.join("incoming");
    let _ = std::fs::remove_dir_all(&incoming);
    std::fs::create_dir_all(&incoming).map_err(|e| format!("{}: {e}", incoming.display()))?;
    let archive = incoming.join(pack::ARCHIVE);
    let signature = incoming.join(pack::SIGNATURE);

    let outcome = (|| {
        fetch(&address(pack::ARCHIVE), &archive)?;
        fetch(&address(pack::SIGNATURE), &signature)?;
        let Some(rules) = pack::checked(&archive, &signature, in_use, verify)? else {
            return Ok(Outcome::Current);
        };
        // The signature goes first: an archive beside the wrong signature is
        // refused when it is next read, and one update later is right again.
        for (from, name) in [(&signature, pack::SIGNATURE), (&archive, pack::ARCHIVE)] {
            let to = store.join(name);
            std::fs::rename(from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        Ok(Outcome::Updated(rules))
    })();
    let _ = std::fs::remove_dir_all(&incoming);
    outcome
}

/// Get `address` into the file `to` with the system's curl: over HTTPS and
/// nothing else, following GitHub's redirect, and giving up on a file larger
/// than a set of rules could be.
pub fn fetch(address: &str, to: &Path) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut curl = Command::new("curl");
    curl.args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args(["--connect-timeout", "15", "--max-time", "120", "--max-filesize", "16777216"])
        .arg("--output")
        .arg(to)
        .arg("--")
        .arg(address)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        // No console window flashing up behind Limen for the time it takes.
        use std::os::windows::process::CommandExt;
        curl.creation_flags(0x0800_0000);
    }
    let out = curl.output().map_err(|e| format!("curl could not be started: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    let why = why.trim().trim_start_matches("curl: ");
    // What GitHub says when the repository has no release, or the release has
    // no such file: nothing has been published to fetch.
    if why.contains("404") {
        return Err(format!("no release of the rules has been published at github.com/{REPOSITORY}"));
    }
    Err(format!("the download did not get there: {why}"))
}
