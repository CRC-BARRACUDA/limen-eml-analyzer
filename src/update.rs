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
//! It is asked for in two ways: the "Update rules" button, and once each time
//! the module is loaded, when its own screen is first opened — in the
//! background, so the screen does not wait for it ([`check_in_background`]).
//! Opening or scoring a message never reaches the network, and nothing about
//! a message is ever sent.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
    Updated(Box<Active>),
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
    download(store, fetch)?;
    install(store, in_use, verify)
}

/// The first half of an update: the latest release's two files, into
/// `incoming` under `store`. Nothing is believed about them yet.
pub fn download(store: &Path, fetch: impl Fn(&str, &Path) -> Result<(), String>) -> Result<(), String> {
    let incoming = store.join("incoming");
    let _ = std::fs::remove_dir_all(&incoming);
    let fetched = (|| {
        std::fs::create_dir_all(&incoming).map_err(|e| format!("{}: {e}", incoming.display()))?;
        fetch(&address(pack::ARCHIVE), &incoming.join(pack::ARCHIVE))?;
        fetch(&address(pack::SIGNATURE), &incoming.join(pack::SIGNATURE))
    })();
    if fetched.is_err() {
        let _ = std::fs::remove_dir_all(&incoming);
    }
    fetched
}

/// The second half: what [`download`] fetched is checked, and installed if it
/// is the team's and newer than `in_use`. Whatever comes of it, `incoming` is
/// gone afterwards.
pub fn install(store: &Path, in_use: &Version, verify: impl Fn(&str, &str) -> Result<String, String>) -> Result<Outcome, String> {
    let incoming = store.join("incoming");
    let archive = incoming.join(pack::ARCHIVE);
    let signature = incoming.join(pack::SIGNATURE);

    let outcome = (|| {
        let Some(rules) = pack::checked(&archive, &signature, in_use, verify)? else {
            return Ok(Outcome::Current);
        };
        // The signature goes first: an archive beside the wrong signature is
        // refused when it is next read, and one update later is right again.
        for (from, name) in [(&signature, pack::SIGNATURE), (&archive, pack::ARCHIVE)] {
            let to = store.join(name);
            std::fs::rename(from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        Ok(Outcome::Updated(Box::new(rules)))
    })();
    let _ = std::fs::remove_dir_all(&incoming);
    outcome
}

/// Where the check made in the background has got to.
enum Background {
    NotStarted,
    Downloading,
    /// Downloaded, or not; waiting to be checked and installed.
    Fetched(Result<(), String>),
    Finished,
}

static BACKGROUND: Mutex<Background> = Mutex::new(Background::NotStarted);

/// Start downloading the latest release, once for as long as the module is
/// loaded, and come back at once. Only the download happens off to the side:
/// the signature is Limen's to check, and Limen is asked from the module's own
/// calls — whichever comes next finds the files waiting ([`fetched`]).
pub fn check_in_background(store: PathBuf) {
    let Ok(mut state) = BACKGROUND.lock() else { return };
    if !matches!(*state, Background::NotStarted) {
        return;
    }
    *state = Background::Downloading;
    drop(state);
    // Sooner given up on than a download somebody is waiting to see finish.
    let spawned = std::thread::Builder::new().name("eml-rules".into()).spawn(move || {
        let outcome = download(&store, |address, to| fetch_within(address, to, 8, 30));
        if let Ok(mut state) = BACKGROUND.lock() {
            *state = Background::Fetched(outcome);
        }
    });
    if spawned.is_err() {
        if let Ok(mut state) = BACKGROUND.lock() {
            *state = Background::Finished;
        }
    }
}

/// Whether the background download is still going: an update asked for by
/// hand waits its turn rather than fetch into the same folder.
pub fn checking() -> bool {
    BACKGROUND.lock().is_ok_and(|s| matches!(*s, Background::Downloading))
}

/// What the background download came to, handed over once: `Ok` means the two
/// files are in `incoming`, for [`install`].
pub fn fetched() -> Option<Result<(), String>> {
    let mut state = BACKGROUND.lock().ok()?;
    if !matches!(*state, Background::Fetched(_)) {
        return None;
    }
    match std::mem::replace(&mut *state, Background::Finished) {
        Background::Fetched(outcome) => Some(outcome),
        _ => None,
    }
}

/// Get `address` into the file `to` with the system's curl: over HTTPS and
/// nothing else, following GitHub's redirect, and giving up on a file larger
/// than a set of rules could be.
pub fn fetch(address: &str, to: &Path) -> Result<(), String> {
    fetch_within(address, to, 15, 120)
}

/// [`fetch`], with how many seconds to wait for a connection and for the file.
fn fetch_within(address: &str, to: &Path, connect: u32, whole: u32) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let (connect, whole) = (connect.to_string(), whole.to_string());
    let mut curl = Command::new("curl");
    curl.args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args(["--connect-timeout", &connect, "--max-time", &whole, "--max-filesize", "16777216"])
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
