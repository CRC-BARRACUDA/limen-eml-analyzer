# eml-analyzer

A native [Limen](https://github.com/CRC-BARRACUDA/Limen) module for deep static analysis and triage of email files: `.eml`, and Outlook `.msg`. Designed for local DFIR environments, it allows analysts to bypass MIME obfuscation, inspect malicious payloads, and evaluate threats without relying on external sandboxes.

Provides the `eml.triage` capability.

## Core Features

* **Outlook `.msg` as well as `.eml`:** A `.msg` is not text but a compound file, with the headers, the text and each attachment in streams of their own. It is read as the mail in it — the headers the mail servers wrote, the body, the files — and scored by the same rules. A message attached to the message (a forward) is opened too. Text saved as bytes is read in the page the message was really written in: one that claims UTF-8 and holds Windows-1251 is read as Windows-1251. A compound file that is not a message, such as an old Word document, is refused, not scored.
* **MIME Obfuscation Bypass:** Deep recursive traversal of nested `multipart` structures to uncover hidden or maliciously packed attachments.
* **In-Memory Archive X-Ray:** Safe, zero-decompression inspection of `.zip` containers (including `.docx`/`.xlsx`/`.docm`/`.xlsm`) — entry names are read from the central directory, never inflated, so a zip bomb has nothing to explode. Identifies hidden executables, Office macros (`vbaProject.bin`), double extensions, and encrypted containers. Other archives (`.rar`, `.7z`, `.tar`, `.gz`) are flagged as archives and scanned as raw bytes for tell-tale names, but are not opened.
* **Authentication & Header Analysis:** Verifies SPF, DKIM, and DMARC status. Flags domain spoofing anomalies between `From` and `Reply-To` headers.
* **IoC Extraction:** Automatically parses plain text and HTML bodies to extract IP addresses, URLs, email addresses, and cryptocurrency wallets (BTC, ETH, XMR).
* **Credential Phishing (no attachment required):** The common case now is one link and one polite sentence. Four things are read off the message body rather than off its files:
  * **Cloaked links.** A link whose query or fragment carries *another* destination — often through a second redirector, often with no scheme and percent-encoded twice. The href reads `tiktok.com`; the browser lands on somebody's compromised WordPress. The final hop is reported under IoCs as `Redirect: …`.
  * **Your own address in the fragment.** A phishing kit puts the recipient's address after the `#`, plain or base64, so the login page it serves opens already filled in. Nothing the server sees, and no ordinary reason for it — an unsubscribe link puts it in the query, which is not flagged.
  * **A request for credentials.** A word of confirmation *and* the thing being confirmed ("confirm your account", "підтвердьте свої облікові дані"), and only when the message also carries a link — the same sentence with nowhere to type it is a notice, not an attack.
  * **A domain hidden before the `@`.** `cert.gov.ua@notify-secure.example` reads as `cert.gov.ua` at a glance, and the part that says who actually sent it is the part a narrow column truncates. Only labels that are never anybody's name count (`com`, `net`, `org`, `gov`, `edu`, `mil`) or a full two-label suffix — `van.de.berg` and `o.brien` are surnames, not domains.
  * **Impersonating your own mail domain.** A message about your `example.org` mailbox that came from somewhere else entirely. Your own IT department writes from your own domain.
* **Heuristic Scoring Engine:** Generates an aggregated 0-100 Risk Score based on HTML anomalies (zero-font, transparent colors, display toggles) and social engineering triggers (urgency, panic, authoritative lures).

## Rules

What a message scores is decided by rules, and the rules are files: `rules/*.toml`, with the lists they name in `rules/lists/*.txt`, in a repository of their own — [`CRC-BARRACUDA/eml-analyzer-rules`](https://github.com/CRC-BARRACUDA/eml-analyzer-rules). The parser only reads the message into *facts* — who it says it is from, where its links go, what its attachments are called and what is inside them — and has no opinion of its own.

A rule is a name, a condition over those facts and what it is worth:

```toml
[[rule]]
id    = "auth.spf"
title = { en = "SPF check failed", uk = "Перевірка SPF не пройдена" }
score = 15
when  = 'auth.spf != "pass"'
```

* **`when`** is an expression in [CEL](https://github.com/cel-expr/cel-spec): comparisons, `&&`, `||`, and `exists` / `all` / `filter` over lists. It can reach nothing but the facts and cannot run for ever.
* **`score`** is a number, or so many points for each thing counted: `score = { each = 2, of = 'count_any(headers.subject, "pressure_words")' }`, with an optional `max`.
* **`severity`** is `critical` or `warning`. Left out, a rule is critical from 50 points.
* **`over = "attachments"`** holds the rule against each attachment in turn, as `a`; it then gives its points once for each one it holds of, and its `note` is written beside them. `detail` is an expression whose text goes where the note has `{}`.
* The score is the sum, stopped at 100.

The facts a condition can ask about:

| | |
|---|---|
| `headers` | `subject`, `message_id`, and `from`, `reply_to`, `to`, `return_path` — each with `raw`, `name`, `address`, `local`, `domain`, `local_has_domain` |
| `auth` | `spf`, `dkim`, `dmarc`: `pass`, `fail`, … or `none` |
| `filters` | `symbols`: the tests the receiving server's spam filter says fired |
| `body` | `text` (as written), `visible` (as read), `html_only`, and `parts` — each with `kind`, `text`, `visible` |
| `links` | each with `url`, `host`, `domain`, `path`, `ext`, `query`, `fragment`, `text`, `text_host`, `redirect`, `source` |
| `attachments` | each with `name`, `lower`, `ext`, `exts`, `size`, `md5`, `is_zip`, `encrypted`, `inner`, `strings`, `links` |
| `iocs` | `ips`, `urls`, `emails`, `wallets` |

And what it can call beyond CEL's own functions:

| | |
|---|---|
| `lower(s)` | lower case, in any alphabet |
| `in_list(s, "list")` | `s` is an entry of the list |
| `has_any(s, "list")` | an entry of the list appears somewhere in `s` |
| `count_any(s, "list")` | how many entries of the list appear in `s` |
| `count_each(texts, "list")` | `count_any` of each text, added up |
| `ends_any(s, "list")` | `s` ends with an entry |
| `names_any(s, "list")` | a word of `s` ends with an entry: a file name in a line of text |
| `like_any(s, "list")` | as `has_any`, seeing through a symbol or a look-alike letter: `Z!mbra`, `Мicrosoft` with a Cyrillic `М` |
| `swapped(s)` | a `!`, `\|` or `$` stands between two letters of `s` |
| `host_in(host, "list")` | the host is an entry, or a subdomain of one |
| `registrable(host)` | `mail.example.co.uk` → `example.co.uk` |
| `carries(s, address)` | `s` holds the address, plainly or as base64 |

A list is one entry a line, compared in lower case, with `#` starting a comment.

A rule that does not parse, names a list that is not there, or fails on a message does not fire and is listed on the dashboard under the score; the others still run.

### Where the rules come from

The library is built with a set of rules, and that is what a fresh install scores with. Newer rules are released on their own, at [`CRC-BARRACUDA/eml-analyzer-rules`](https://github.com/CRC-BARRACUDA/eml-analyzer-rules), without a new build of the module:

- A release is a tag with two files attached: `rules.zip` — the repository's `rules/` folder, with its `VERSION`, made without compression (`git archive --format=zip -0`) — and `rules.zip.sig`, the team's detached OpenPGP signature of it.
- The latest release is looked for in the background once each time the module is loaded, when its screen is first opened, and whenever the `update_rules` method is called (there is no button for it). Limen checks the signature against the team's keys built into it; only then is the archive opened. Unsigned, signed by another key, or changed after signing: it is discarded and the rules in use stay.
- A release is taken only if it is newer than the rules in use, so an old signed release cannot be replayed to remove a rule. It replaces the built-in rules whole.
- The two files are kept as downloaded under `tools/rules/` in the module's folder and verified again each time the module loads. Nothing is unpacked to disk.
- The start screen and the dashboard say which rules are in use: `Rules 1.0.0 (built in)` or `Rules 1.4.0, signed by CRC-BARRACUDA`.

### Building with the rules

This repository holds no rules. The set the library is built with is the rules repository at one commit, pinned as a git submodule in `rules-repo/`; `build.rs` reads `rules-repo/rules/` and builds in every pack and list it finds, so a new list needs no line of code here.

```sh
git clone --recurse-submodules https://github.com/CRC-BARRACUDA/limen-eml-analyzer
# or, in a clone made without them:
git submodule update --init
```

A build without the submodule stops and says so. To build with newer rules, move the pin and commit it:

```sh
git -C rules-repo fetch && git -C rules-repo checkout <tag or commit>
git add rules-repo
```

A rule is written and committed in the rules repository — `rules-repo/` is a checkout of it, and the tests here run against whatever is in it — and what it is expected to do is a test in `src/tests/`.

### Rules of your own

**Rules** on the start screen opens a window listing every team rule — its title, points and id; a double click on one shows it as it is written, with the lists it names. **Open rules** in it writes the rules in use out as files (`tools/rules/in-use/` in the module's folder) and shows the folder: a copy to read, written afresh each time, which is never read back. **Custom rules** in it opens the list of your own files: drop a rule pack (`.toml`) or a list (`.txt`) on the field, or choose one, and press **Add**; right-click a file to remove it. Adding a file under a name already there replaces it.

The files are kept in `state/modules/eml-analyzer/rules` under Limen's own folder (`*.toml`, and `lists/*.txt`); **Open folder** shows it, with a page on how a rule is written, and files put there by hand are picked up as well. They are read on top of the team's rules. An update of the rules or of the module does not touch the folder.

- They add rules and take none away: a rule with the id of a team rule is left out, so a custom file cannot replace or switch off a team rule or lower a score.
- A custom list needs a name of its own. One named as a team list is left out — some team rules read a list to tell who is *not* suspect, so a line added to it could quiet a rule. Custom rules may read the team's lists as they are.
- They are not signed, and every place a score is shown says so: the rules line counts them (`Rules 1.4.0, signed by CRC-BARRACUDA + 2 custom`), and each one that fired is marked `(custom rule)` on the dashboard and in a report.

Custom rules need a Limen that gives a module a lasting folder (`host.data_dir`).

Updating needs a Limen that can check a signature for a module (`host.verify_team_signature`); on an older one the built-in rules are used.

## API Methods

| Method | Description |
|---|---|
| `scan` | Returns a complete analysis JSON containing `eml_hash`, `headers`, `scoring` (the score, each rule that fired with its title and points, and any rule that could not be evaluated), `iocs`, and `attachments`. |
| `ui` | The landing view: a native File Picker with drag-and-drop support. |
| `rules` | A pop-up listing the team rules in use, with the way to the custom ones. |
| `open_rules` | Writes the team rules in use out as files to read, and opens the folder. |
| `custom_rules` / `custom_add` / `custom_remove` / `custom_open` | The pop-up of the user's own rule files: listing them, adding the dropped or chosen file, removing one, and opening their folder. |
| `update_rules` | Downloads the latest signed release of the rules and takes it up if it is the team's and newer. With `ui`, which starts the same check in the background once, the only method that reaches the network. |
| `dashboard` | Visual report rendering the final Risk Score and a detailed breakdown of triggered heuristics. |
| `view_iocs` / `view_atts` | Interactive data tables for extracted IoCs and attachments with contextual actions (e.g., Save to disk, Extract Strings). |
| `copy_ioc` | Copies one indicator to the clipboard — its value alone, or defanged (`hxxps://evil[.]test/…`) so that nothing it is pasted into makes a link of it. On the right-click menu of every indicator. |
| `check_reputation` | Cross-module RPC. Forwards extracted hashes or IoCs to `osint.reputation` (if installed) for external threat intelligence checks. |

## Permissions

```toml
[permissions]
# Required to read the user-selected .eml file and save extracted payloads to local disk.
filesystem = ["<user-selected>"]
# Copying an indicator through the desktop's clipboard tool, and the system's
# curl for the rules download.
subprocess = true
# The latest signed release of the rules, from GitHub: looked for when the
# module's screen is first opened.
# Nothing about a message is sent anywhere.
network = ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"]
```
