use std::collections::HashMap;
use std::sync::OnceLock;

use limen_sdk_rust::ui::{button, file, label, menu_item, notice, row, separator, step, table, window, window_modal_sized};
use limen_sdk_rust::{export_module, json, rpc, Catalog, Handler, Host, RpcError, Value};
use base64::{Engine as _, engine::general_purpose::STANDARD};

mod clipboard;
mod facts;
mod headers;
mod ioc;
mod links;
mod msg;
mod pack;
mod parser;
mod rules;
mod update;

fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        Catalog::new(&[
            ("en", include_str!("../locales/en.toml")),
            ("uk", include_str!("../locales/uk.toml")),
        ])
    })
}

/// Reduce the name an attachment gives itself to a bare file name.
///
/// `Content-Disposition: filename=` is written by whoever sent the message, so
/// it is hostile input: it can carry directory components
/// (`../../.config/autostart/x.desktop`), separators of either platform, or
/// control characters that hide the real extension. Keep the last component
/// only, and never hand back something empty for the save dialog to start from.
fn safe_name(declared: &str) -> String {
    let base = declared.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    match cleaned.trim() {
        "" | "." | ".." => "dump.bin".to_string(),
        name => name.to_string(),
    }
}

#[derive(Default)]
struct EmlAnalyzer {
    last_scan: Value,
    last_attachments: HashMap<String, Value>,
    /// Whether the folder of installed rules has been looked in yet.
    rules_looked_for: bool,
}

impl Handler for EmlAnalyzer {
    fn capabilities(&self) -> Vec<String> {
        vec!["eml.triage".into()]
    }

    fn invoke(&mut self, _cap: &str, method: &str, params: Value, host: &Host) -> Result<Value, RpcError> {
        let lang = host.locale();
        let has_osint = host.has_capability("osint.reputation");
        // Optional companion, discovered per call rather than remembered: a
        // report module installed while this tab is open should make the button
        // appear on the next draw.
        let has_report = host.has_capability("report.build");
        if !self.rules_looked_for {
            self.rules_looked_for = true;
            // The user's own rules are kept where an update of the module
            // does not reach.
            if let Some(dir) = host.data_dir() {
                pack::set_custom_dir(std::path::Path::new(&dir).join("rules"));
            }
            load_rules(host);
        } else if method == "ui" && pack::custom_changed() {
            // The user edited their rules: opening the screen takes them up.
            load_rules(host);
        }
        // Newer rules downloaded in the background are taken up by whichever
        // call comes next — so a message opened a moment later is scored
        // with them.
        let updated = take_up_fetched_rules(host, &lang);

        let answer = match method {
            "ui" => {
                // Opening the module's own screen is what looks for newer
                // rules; a scan asked for by another module does not.
                if let Some(dir) = host.module_dir() {
                    update::check_in_background(pack::store(&dir));
                }
                Ok(self.idle_view(&lang))
            }
            "update_rules" => Ok(self.update_rules(host, &lang)),
            "rules" => Ok(self.rules_view(&lang)),
            "rule_text" => Ok(self.rule_text_view(&params, &lang)),
            "custom_rules" => {
                // Files put in the folder by hand show up on opening this.
                if pack::custom_changed() {
                    load_rules(host);
                }
                Ok(self.custom_view(&lang))
            }
            "custom_add" => Ok(self.custom_add(&params, host, &lang)),
            "custom_remove" => Ok(self.custom_remove(&params, host, &lang)),
            "custom_open" => Ok(self.open_custom_rules(host, &lang)),
            "open_rules" => Ok(self.open_rules(host, &lang)),
            "scan" => Ok(self.scan(&params, &lang)),
            "dashboard" => Ok(self.render_dashboard(has_osint, has_report, &lang)),
            "make_report" => Ok(self.make_report(host, &lang)),
            "view_iocs" => Ok(self.view_iocs(has_osint, &lang)),
            "copy_ioc" => Ok(self.copy_ioc(&params, has_osint, host, &lang)),
            "view_atts" => Ok(self.view_atts(has_osint, &lang)),
            "check_reputation" => Ok(self.check_reputation(&params, host, &lang)),
            "save_file" => Ok(self.save_file(&params, host, &lang)),
            "extract_strings" => Ok(self.run_strings(&params, &lang)),
            other => Err(RpcError::new(rpc::METHOD_NOT_FOUND, format!("No method {}", other))),
        };
        // Newer rules were just taken up: said once, on whatever screen this
        // call answers with — unless that screen has something of its own to
        // say.
        match (answer, updated) {
            (Ok(view), Some(said)) if view.get("widgets").is_some() && view.get("notice").is_none() => Ok(notice(view, "ok", said)),
            (answer, _) => answer,
        }
    }
}

/// Take up the release of the rules that is installed, if there is one and it
/// is the team's — otherwise the built-in rules, and the console says why —
/// with the user's own rules on top of either.
fn load_rules(host: &Host) {
    let verify = |file: &str, signature: &str| host.verify_team_signature(file, signature).map(|by| by.name).map_err(|e| e.message);
    let installed = match host.module_dir() {
        Some(dir) => pack::installed(&pack::store(&dir), verify),
        None => Ok(None),
    };
    let rules = match installed {
        Ok(Some(rules)) => {
            host.log(&format!("[rules] using rules {}, signed by {}", rules.version, rules.signed_by.as_deref().unwrap_or("?")));
            rules
        }
        Ok(None) => pack::Active::builtin(),
        Err(why) => {
            host.log(&format!("[rules] the installed rules are not used, the built-in ones are: {why}"));
            pack::Active::builtin()
        }
    };
    pack::activate(rules);
    let custom = pack::active().rules.custom();
    if custom > 0 {
        host.log(&format!("[rules] {custom} custom rule(s) of the user's own are in use"));
    }
}

/// The pop-ups about the rules, and the field a custom file is dropped on.
const RULES_MODAL: &str = "eml_rules";
const CUSTOM_MODAL: &str = "eml_custom_rules";
const RULE_MODAL: &str = "eml_rule_text";
const CUSTOM_FILE: &str = "custom_rule_file";

/// What the user finds in their rules folder the first time they open it.
const CUSTOM_README: &str = include_str!("CUSTOM.txt");

/// Check and install the release the background download fetched, if it has
/// finished. `Some`: newer rules are now in use, and what to tell the user.
/// Anything else is said to the console only — nobody asked for this check,
/// so nobody is shown an error for it.
fn take_up_fetched_rules(host: &Host, lang: &str) -> Option<String> {
    match update::fetched()? {
        Ok(()) => {}
        Err(why) => {
            host.log(&format!("[rules] no check for newer rules: {why}"));
            return None;
        }
    }
    let dir = host.module_dir()?;
    let in_use = pack::active();
    let version = pack::Version::parse(&in_use.version).unwrap_or_else(pack::Version::builtin);
    let verify = |file: &str, signature: &str| host.verify_team_signature(file, signature).map(|by| by.name).map_err(|e| e.message);
    match update::install(&pack::store(&dir), &version, verify) {
        Ok(update::Outcome::Updated(rules)) => {
            let who = rules.signed_by.clone().unwrap_or_else(|| "?".into());
            host.log(&format!("[rules] updated to rules {}, signed by {who}", rules.version));
            let said = catalog().tr(lang, "rules.updated").replace("{v}", &rules.version).replace("{who}", &who);
            pack::activate(*rules);
            Some(said)
        }
        Ok(update::Outcome::Current) => None,
        Err(why) => {
            host.log(&format!("[rules] the newer rules were not taken: {why}"));
            None
        }
    }
}

/// Which rules a score was, or will be, made with: one quiet line. The user's
/// own rules are counted in it — a score they had a part in is not the team's
/// alone, and whoever reads it should see that.
fn rules_line(version: &str, signed_by: Option<&str>, custom: u64, lang: &str) -> String {
    let t = |k: &str| catalog().tr(lang, k);
    let team = match signed_by {
        Some(who) => t("ui.rules_signed").replace("{v}", version).replace("{who}", who),
        None => t("ui.rules_builtin").replace("{v}", version),
    };
    if custom == 0 {
        return team;
    }
    format!("{team} {}", t("ui.rules_custom").replace("{n}", &custom.to_string()))
}

/// One line of a report's summary, as `name: value`.
///
/// The name is taken as it is written for the screen, where several of these
/// carry their own colon — `From:`. Left in, the line reads `From:: someone`,
/// and a reader that splits it at the first colon shows a value beginning with
/// the second.
fn figure(name: &str, value: &str) -> String {
    format!("{}: {value}", name.trim_end().trim_end_matches(':').trim_end())
}

impl EmlAnalyzer {
    fn idle_view(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let rules = pack::active();
        let custom = rules.rules.custom() as u64;
        // The check for newer rules goes on behind this screen and is not
        // waited for here: a screen that asked again while it ran would
        // replace itself, and close any pop-up the user had opened over it.
        // What it finds is taken up by the next thing the user does.
        window(
            t("ui.title"),
            vec![
                file("file_path").label(t("ui.path")).browse(t("ui.browse")),
                button(t("ui.scan"), "eml.triage", "scan").primary(),
                separator(),
                row(vec![
                    label(rules_line(&rules.version, rules.signed_by.as_deref(), custom, lang)).weak(),
                    button(t("ui.rules_setup"), "eml.triage", "rules"),
                ]),
            ],
        )
    }

    /// The rules in use, as a pop-up over the start screen: where the team's
    /// are from, each of them by name, and the way to the user's own.
    fn rules_view(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let rules = pack::active();
        let listed = rules.rules.listing();
        let custom = listed.iter().filter(|r| r.custom).count();

        let from = vec![
            label(rules_line(&rules.version, rules.signed_by.as_deref(), 0, lang)).strong(),
            button(t("rules.open"), "eml.triage", "open_rules"),
        ];
        let title_of = |r: &rules::Listed<'_>| r.title.get(lang).or_else(|| r.title.get("en")).cloned().unwrap_or_else(|| r.id.to_string());
        let rows: Vec<Vec<String>> = listed.iter().filter(|r| !r.custom).map(|r| vec![title_of(r), r.points.clone(), r.id.to_string()]).collect();

        window_modal_sized(
            t("rules.title"),
            RULES_MODAL,
            820.0,
            vec![
                row(from),
                label(t("rules.hint")).weak(),
                // A double click on a rule shows it as it is written.
                table(vec![t("rules.col_rule"), t("rules.col_points"), t("rules.col_id")], rows)
                    .row_ids(listed.iter().filter(|r| !r.custom).map(|r| r.id.to_string()).collect())
                    .on_activate_here("eml.triage", "rule_text"),
                separator(),
                row(vec![
                    button(t("rules.custom_n").replace("{n}", &custom.to_string()), "eml.triage", "custom_rules").primary(),
                    // Not a bare dismiss: the start screen's line about the
                    // rules is drawn again with what was changed here.
                    button(t("rules.close"), "eml.triage", "ui"),
                ]),
            ],
        )
    }

    /// One rule as it is written, over the rules pop-up: its text, the file it
    /// is in and the lists it names.
    fn rule_text_view(&self, params: &Value, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");
        let rules = pack::active();
        let Some(rule) = rules.rule_text(id) else {
            return notice(self.rules_view(lang), "error", t("errors.not_found"));
        };
        let title = rules
            .rules
            .listing()
            .iter()
            .find(|r| r.id == id)
            .and_then(|r| r.title.get(lang).or_else(|| r.title.get("en")).cloned())
            .unwrap_or_else(|| id.to_string());
        let mut widgets = vec![label(title).heading(), label(rule.file).weak(), separator(), label(rule.text).mono()];
        if !rule.lists.is_empty() {
            widgets.push(separator());
            for (name, entries) in rule.lists {
                widgets.push(label(format!("lists/{name}.txt — {}", t("rules.n_entries").replace("{n}", &entries.to_string()))).weak());
            }
        }
        widgets.push(separator());
        widgets.push(button(t("rules.back"), "eml.triage", "rules"));
        window_modal_sized(id, RULE_MODAL, 820.0, widgets)
    }

    /// The user's own rules, over the rules pop-up: each file, a place to drop
    /// or choose another, and what is wrong with any that do not load.
    fn custom_view(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let Some(dir) = pack::custom_dir() else {
            return window_modal_sized(
                t("rules.custom_title"),
                CUSTOM_MODAL,
                720.0,
                vec![label(t("rules.no_custom")).strong(), button(t("rules.back"), "eml.triage", "rules")],
            );
        };
        let files = pack::custom_files(&dir);
        let mut widgets = vec![label(t("rules.custom_about")).weak()];
        if files.is_empty() {
            widgets.push(label(t("rules.custom_none")).strong());
        } else {
            let rows = files
                .iter()
                .map(|f| {
                    let holds = match (f.pack, f.count) {
                        (true, Some(n)) => t("rules.n_rules").replace("{n}", &n.to_string()),
                        (false, Some(n)) => t("rules.n_entries").replace("{n}", &n.to_string()),
                        (_, None) => t("rules.unreadable"),
                    };
                    vec![f.name.clone(), if f.pack { t("rules.kind_pack") } else { t("rules.kind_list") }, holds]
                })
                .collect();
            let remove = menu_item(t("rules.remove"), "eml.triage", "custom_remove").confirm(&t("rules.remove_ask"), "");
            widgets.push(
                table(vec![t("rules.col_file"), t("rules.col_kind"), t("rules.col_holds")], rows)
                    .row_ids(files.iter().map(|f| f.id.clone()).collect())
                    .row_menu(vec![remove]),
            );
        }
        // What the files got wrong, said where they are managed.
        let active = pack::active();
        for problem in active.rules.problems().iter().filter(|p| p.starts_with("custom/")) {
            widgets.push(step(problem.clone(), "warning"));
        }
        widgets.push(separator());
        widgets.push(file(CUSTOM_FILE).label(t("rules.add_label")).browse(t("ui.browse")));
        widgets.push(row(vec![
            button(t("rules.add"), "eml.triage", "custom_add").primary(),
            button(t("rules.open_folder"), "eml.triage", "custom_open"),
            button(t("rules.back"), "eml.triage", "rules"),
        ]));
        window_modal_sized(t("rules.custom_title"), CUSTOM_MODAL, 720.0, widgets)
    }

    /// Add the file dropped on, or chosen in, the custom rules pop-up.
    fn custom_add(&self, params: &Value, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let path = params.get(CUSTOM_FILE).and_then(Value::as_str).unwrap_or("").trim();
        let Some(dir) = pack::custom_dir() else {
            return self.custom_view(lang);
        };
        if path.is_empty() {
            return notice(self.custom_view(lang), "warning", t("rules.add_empty"));
        }
        match pack::custom_add(&dir, std::path::Path::new(path)) {
            Ok(name) => {
                host.log(&format!("[rules] custom file added: {name}"));
                load_rules(host);
                // Added is not the same as in use: a rule in it may not parse.
                let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
                let wrong = pack::active().rules.problems().iter().find(|p| p.starts_with(&format!("custom/{stem}:")) || p.starts_with(&format!("custom/lists/{stem}:"))).cloned();
                match wrong {
                    Some(problem) => notice(self.custom_view(lang), "warning", problem),
                    None => notice(self.custom_view(lang), "ok", t("rules.added").replace("{name}", &name)),
                }
            }
            Err(why) => notice(self.custom_view(lang), "error", why),
        }
    }

    /// Take away the custom file whose row was right-clicked.
    fn custom_remove(&self, params: &Value, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(dir) = pack::custom_dir() else {
            return self.custom_view(lang);
        };
        match pack::custom_remove(&dir, id) {
            Ok(()) => {
                host.log(&format!("[rules] custom file removed: {id}"));
                load_rules(host);
                notice(self.custom_view(lang), "ok", t("rules.removed"))
            }
            Err(why) => notice(self.custom_view(lang), "error", why),
        }
    }

    /// Write the team's rules in use out as files and show the folder: the
    /// rules themselves, to read. A copy — see [`pack::Active::write_out`].
    fn open_rules(&self, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let Some(dir) = host.module_dir() else {
            return notice(self.rules_view(lang), "error", t("rules.no_folder"));
        };
        let shown = pack::shown(&dir);
        if let Err(why) = pack::active().write_out(&shown) {
            return notice(self.rules_view(lang), "error", why);
        }
        host.open("path", &shown.to_string_lossy());
        notice(self.rules_view(lang), "info", t("rules.opened"))
    }

    /// Show the user the folder their own rules are kept in, with a page in it
    /// that says how to write one. Made on the first asking.
    fn open_custom_rules(&self, host: &Host, lang: &str) -> Value {
        let Some(dir) = pack::custom_dir() else {
            return self.custom_view(lang);
        };
        let made = std::fs::create_dir_all(dir.join("lists")).and_then(|()| {
            let readme = dir.join("README.txt");
            if readme.exists() { Ok(()) } else { std::fs::write(readme, CUSTOM_README) }
        });
        if let Err(e) = made {
            return notice(self.custom_view(lang), "error", format!("{}: {e}", dir.display()));
        }
        host.open("path", &dir.to_string_lossy());
        self.custom_view(lang)
    }

    /// Fetch the latest release of the rules and take it up if it is the
    /// team's and newer. The one thing here that reaches the network, and only
    /// because the button was pressed.
    fn update_rules(&self, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let Some(dir) = host.module_dir() else {
            return notice(self.rules_view(lang), "error", t("rules.no_folder"));
        };
        // The button is not on the screen while the background check runs,
        // but the method can still be called.
        if update::checking() {
            return self.rules_view(lang);
        }
        let in_use = pack::active();
        let version = pack::Version::parse(&in_use.version).unwrap_or_else(pack::Version::builtin);
        let verify = |file: &str, signature: &str| {
            host.verify_team_signature(file, signature).map(|by| by.name).map_err(|e| {
                // A Limen from before modules could ask it this.
                if e.code == rpc::METHOD_NOT_FOUND { t("rules.old_limen") } else { e.message }
            })
        };
        match update::update(&pack::store(&dir), &version, update::fetch, verify) {
            Ok(update::Outcome::Updated(rules)) => {
                let said = t("rules.updated").replace("{v}", &rules.version).replace("{who}", rules.signed_by.as_deref().unwrap_or("?"));
                host.log(&format!("[rules] updated to rules {}, signed by {}", rules.version, rules.signed_by.as_deref().unwrap_or("?")));
                pack::activate(*rules);
                notice(self.rules_view(lang), "ok", said)
            }
            Ok(update::Outcome::Current) => notice(self.rules_view(lang), "ok", t("rules.current").replace("{v}", &in_use.version)),
            Err(why) => {
                host.log(&format!("[rules] not updated: {why}"));
                notice(self.rules_view(lang), "error", format!("{} {why}", t("rules.failed")))
            }
        }
    }

    /// Something went wrong before there was anything to look at — an empty
    /// path, a file that would not parse.
    ///
    /// It carries the file picker, not just the message. An error screen with
    /// nothing on it is a dead end: the analyst has read the sentence, and the
    /// only way back to the thing they came to do is to close the tab and open
    /// it again.
    fn error_view(&self, lang: &str, message: impl Into<String>) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        window(
            t("ui.error"),
            vec![
                label(message.into()).strong(),
                separator(),
                file("file_path").label(t("ui.path")).browse(t("ui.browse")),
                button(t("ui.scan"), "eml.triage", "scan").primary(),
            ],
        )
    }

    /// Shown when a view that needs a parsed message is reached before there is
    /// one. `last_scan` stays `Null` until `scan` succeeds, and any method can
    /// be invoked at any time — a tab restored on start-up, `limen-cli run
    /// eml.triage dashboard`. This used to be an `unwrap()`, and a panic cannot
    /// unwind out of the `extern "C"` entry point: it aborted the host process,
    /// taking every other tab down with it.
    fn no_scan_view(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        window(
            t("ui.title"),
            vec![
                label(t("errors.no_scan")).strong(),
                separator(),
                file("file_path").label(t("ui.path")).browse(t("ui.browse")),
                button(t("ui.scan"), "eml.triage", "scan").primary(),
            ],
        )
    }

    /// An error on something opened *from* a scan — a row's strings, a
    /// reputation lookup. The message, and the way back to the report it came
    /// from, which is where the analyst was.
    fn dead_end(&self, lang: &str, message: impl Into<String>) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        window(
            t("ui.error"),
            vec![
                label(message.into()).strong(),
                separator(),
                button(t("ui.back"), "eml.triage", "dashboard"),
            ],
        )
    }

    fn scan(&mut self, params: &Value, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let path = params.get("file_path").and_then(Value::as_str).unwrap_or("");
        
        if path.is_empty() {
            return self.error_view(lang, t("errors.empty"));
        }

        match parser::parse(path) {
            Ok(data) => {
                self.last_scan = data.clone();
                self.last_attachments.clear();
                if let Some(atts) = data.get("attachments").and_then(Value::as_array) {
                    for (i, att) in atts.iter().enumerate() {
                        self.last_attachments.insert(i.to_string(), att.clone());
                    }
                }
                self.render_simple_summary(lang)
            },
            Err(e) => self.error_view(lang, e),
        }
    }

    fn render_simple_summary(&self, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        
        let Some(scoring) = self.last_scan.get("scoring") else {
            return self.no_scan_view(lang);
        };
        let score = scoring.get("score").and_then(Value::as_u64).unwrap_or(0);
        
        let (verdict_text, verdict_state) = match score {
            0..=30 => (t("ui.simple_safe"), "done"),
            31..=60 => (t("ui.simple_warn"), "warning"),
            _ => (t("ui.simple_danger"), "error"),
        };

        let mut widgets = vec![
            separator(),
            label(format!("{}: {}/100", t("ui.score"), score)).heading(),
            step(verdict_text, verdict_state).heading(),
            separator(),
        ];

        if score > 30 {
            widgets.push(label(t("ui.cert_msg")).strong());
            widgets.push(label(t("ui.cert_contacts")).mono());
            widgets.push(label(t("ui.cert_pgp")).mono().weak());
            widgets.push(separator());
        }

        widgets.push(button(t("ui.details"), "eml.triage", "dashboard").primary());
        
        window(t("ui.title"), widgets)
    }

    fn render_dashboard(&self, has_osint: bool, has_report: bool, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        
        let Some(scoring) = self.last_scan.get("scoring") else {
            return self.no_scan_view(lang);
        };
        let score = scoring.get("score").and_then(Value::as_u64).unwrap_or(0);
        let triggers = scoring.get("triggers").and_then(Value::as_array).unwrap_or(&vec![]).clone();
        
        let (r_label, r_icon) = match score {
            0..=30 => (t("ui.score_low"), "done"),
            31..=60 => (t("ui.score_med"), "warning"),
            _ => (t("ui.score_high"), "error"),
        };

        let Some(headers) = self.last_scan.get("headers") else {
            return self.no_scan_view(lang);
        };
        let subj = headers.get("subject").and_then(Value::as_str).unwrap_or("");
        let from = headers.get("from").and_then(Value::as_str).unwrap_or("");
        
        let get_st = |k: &str| if headers.get(k).and_then(Value::as_bool).unwrap_or(false) { "done" } else { "error" };

        let mut widgets = vec![
            label(t("ui.summary")).heading(),
            step(format!("{}: {}/100 - {}", t("ui.score"), score, r_label), r_icon),
            separator(),
            label(t("ui.triggers")).heading(),
        ];

        if triggers.is_empty() {
            widgets.push(label(t("ui.no_triggers")).weak());
        } else {
            for tr in triggers {
                let pts = tr.get("pts").and_then(Value::as_u64).unwrap_or(0);
                // The rule says how grave it is; a scan from before rules did
                // is told by its points, as it was then.
                let state = match tr.get("severity").and_then(Value::as_str) {
                    Some("critical") => "error",
                    Some(_) => "warning",
                    None if pts >= 50 => "error",
                    None => "warning",
                };
                widgets.push(step(format!("+{} | {}", pts, self.reason_text(&tr, lang)), state));
            }
        }

        // A rule that could not be evaluated did not fire, and a score that is
        // missing a rule should say so rather than look complete.
        let problems = scoring.get("problems").and_then(Value::as_array).map_or(0, Vec::len);
        if problems > 0 {
            widgets.push(step(t("ui.rule_problems").replace("{n}", &problems.to_string()), "warning"));
            for p in scoring.get("problems").and_then(Value::as_array).into_iter().flatten() {
                widgets.push(label(format!("      {}", p.as_str().unwrap_or(""))).weak());
            }
        }

        if let Some(rules) = scoring.get("rules") {
            let version = rules.get("version").and_then(Value::as_str).unwrap_or("");
            let signed_by = rules.get("signed_by").and_then(Value::as_str);
            let custom = rules.get("custom").and_then(Value::as_u64).unwrap_or(0);
            widgets.push(label(rules_line(version, signed_by, custom, lang)).weak());
        }

        widgets.push(separator());
        widgets.push(label(t("headers.title")).heading());
        widgets.push(row(vec![label(t("headers.subject")).strong(), label(subj.to_string())]));
        widgets.push(row(vec![label(t("headers.from")).strong(), label(from.to_string())]));

        if headers.get("spoofed").and_then(Value::as_bool).unwrap_or(false) {
            widgets.push(step(t("headers.spoofed"), "error"));
        }

        widgets.push(step(t("headers.spf"), get_st("spf_pass")));
        widgets.push(step(t("headers.dkim"), get_st("dkim_pass")));
        widgets.push(step(t("headers.dmarc"), get_st("dmarc_pass")));

        let eml_hash = self.last_scan.get("eml_hash").and_then(Value::as_str).unwrap_or("");
        if !eml_hash.is_empty() {
            widgets.push(separator());
            widgets.push(label(format!("EML MD5: {}", eml_hash)).mono().weak());
            if has_osint {
                widgets.push(button(t("menu.check_eml"), "osint.reputation", "check_hash").args(json!({ "hash": eml_hash })));
            }
        }

        widgets.push(separator());
        let mut actions = vec![
            button(t("ui.view_iocs"), "eml.triage", "view_iocs"),
            button(t("ui.view_atts"), "eml.triage", "view_atts"),
        ];
        // Only while a report provider is loaded — a button that calls a
        // capability nobody provides is one that answers with an error.
        if has_report {
            actions.push(button(t("ui.report"), "eml.triage", "make_report"));
        }
        widgets.push(row(actions));

        window(t("ui.title"), widgets)
    }

    /// Hand the analysis to whatever report provider is installed.
    fn make_report(&self, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let Some(spec) = self.report_spec(lang) else {
            return self.error_view(lang, t("errors.no_scan"));
        };
        match host.call("report.build", "build", spec) {
            // The provider's own screen — its preview, with the buttons that
            // write the file.
            Ok(v) if v.get("widgets").is_some() => v,
            Ok(_) => window(t("ui.title"), vec![label(t("report.written")).strong()]),
            Err(e) => window(
                t("ui.title"),
                vec![label(t("report.failed")).strong(), label(format!("{e}")).weak()],
            ),
        }
    }

    /// The last analysis as a report spec, or `None` if nothing was analysed.
    ///
    /// Separate from the call that sends it so it can be read in a test: what
    /// goes into a report is the part worth pinning down, and the sending is a
    /// line of plumbing.
    ///
    /// The document is the message as this module read it — the verdict and
    /// what produced it, who it claims to be from and whether that was
    /// authenticated, every attachment with its hash, and every indicator. It
    /// is the thing attached to a ticket, so nothing is left for the reader to
    /// go back to the tool for.
    fn report_spec(&self, lang: &str) -> Option<Value> {
        let t = |k: &str| catalog().tr(lang, k);
        let scoring = self.last_scan.get("scoring")?;
        let headers = self.last_scan.get("headers")?;
        let score = scoring.get("score").and_then(Value::as_u64).unwrap_or(0);
        let verdict = match score {
            0..=30 => t("ui.score_low"),
            31..=60 => t("ui.score_med"),
            _ => t("ui.score_high"),
        };
        let field = |k: &str| headers.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let flag = |k: &str| {
            if headers.get(k).and_then(Value::as_bool).unwrap_or(false) {
                t("report.pass")
            } else {
                t("report.fail")
            }
        };
        let hash = self
            .last_scan
            .get("eml_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        // What identifies the message itself, and what was decided about it.
        let mut sections = vec![json!({
            "heading": t("headers.title"),
            "columns": [t("report.field"), t("report.value")],
            "rows": [
                [t("headers.subject"), field("subject")],
                [t("headers.from"), field("from")],
                [t("report.reply_to"), field("reply_to")],
                [t("report.to"), field("to")],
                [t("headers.spf"), flag("spf_pass")],
                [t("headers.dkim"), flag("dkim_pass")],
                [t("headers.dmarc"), flag("dmarc_pass")],
                [t("report.hash"), hash.clone()],
            ],
        })];

        // Why it scored what it scored, worst first — the order somebody reads
        // a verdict in.
        let mut triggers: Vec<(u64, String)> = scoring
            .get("triggers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|tr| {
                        (
                            tr.get("pts").and_then(Value::as_u64).unwrap_or(0),
                            self.reason_text(tr, lang),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        triggers.sort_by_key(|(pts, _)| std::cmp::Reverse(*pts));
        if !triggers.is_empty() {
            sections.push(json!({
                "heading": t("ui.triggers"),
                "columns": [t("report.points"), t("report.reason")],
                "rows": triggers.iter()
                    .map(|(pts, why)| vec![format!("+{pts}"), why.clone()])
                    .collect::<Vec<_>>(),
            }));
        }

        let atts = self.last_scan.get("attachments").and_then(Value::as_array);
        if let Some(atts) = atts.filter(|a| !a.is_empty()) {
            sections.push(json!({
                "heading": t("atts.title"),
                "columns": [t("atts.filename"), t("atts.size"), t("atts.hash"), t("atts.note")],
                "rows": atts.iter().map(|a| vec![
                    a.get("filename").and_then(Value::as_str).unwrap_or("").to_string(),
                    a.get("size").and_then(Value::as_u64).unwrap_or(0).to_string(),
                    a.get("hash").and_then(Value::as_str).unwrap_or("").to_string(),
                    self.note_text(a.get("note"), lang),
                ]).collect::<Vec<_>>(),
            }));
        }

        if let Some(iocs) = self.last_scan.get("iocs").and_then(Value::as_array) {
            if !iocs.is_empty() {
                sections.push(json!({
                    "heading": t("iocs.title"),
                    "columns": [t("iocs.indicator")],
                    "rows": iocs.iter()
                        .filter_map(Value::as_str)
                        .map(|i| vec![i.to_string()])
                        .collect::<Vec<_>>(),
                }));
            }
        }

        let attachments = self.last_scan.get("attachments").and_then(Value::as_array).map_or(0, Vec::len);
        let indicators = self.last_scan.get("iocs").and_then(Value::as_array).map_or(0, Vec::len);
        Some(json!({
            "title": t("report.title"),
            "subtitle": field("subject"),
            // Filed under the message's own hash: two copies of one phishing
            // run have the same subject and different files, and the hash is
            // what a ticket refers to.
            "file_name": format!("eml_{}", hash.chars().take(12).collect::<String>()),
            "format": "view",
            // `name: value`, with exactly one colon: several of these labels
            // are the dashboard's, where they are written with their own — and
            // "From:: someone" is what a second one looks like once the report
            // splits the line to lay it out.
            "summary": [
                figure(&t("ui.score"), &format!("{score}/100 — {verdict}")),
                figure(&t("atts.title"), &attachments.to_string()),
                figure(&t("iocs.title"), &indicators.to_string()),
                figure(&t("headers.from"), &field("from")),
            ],
            "charts": [],
            "sections": sections,
        }))
    }

    fn view_iocs(&self, has_osint: bool, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let mut widgets = vec![
            row(vec![button(t("ui.back"), "eml.triage", "dashboard")]),
            separator(),
            label(t("iocs.title")).heading(), 
            separator()
        ];
        
        if let Some(iocs) = self.last_scan.get("iocs").and_then(Value::as_array) {
            if iocs.is_empty() {
                widgets.push(label(t("iocs.empty")).weak());
            } else {
                let cols = vec![t("iocs.indicator")];
                let mut rows = Vec::new();
                let mut row_ids = Vec::new();
                let mut menus = Vec::new();

                for (i, ioc) in iocs.iter().enumerate() {
                    let val = ioc.as_str().unwrap_or("");
                    rows.push(vec![val.to_string()]);
                    row_ids.push(i.to_string());

                    // Every indicator can be copied — it is there to be taken
                    // somewhere else. The defanged copy is offered where there
                    // is something to defang: a wallet address was never a link.
                    let mut menu = vec![menu_item(t("menu.copy"), "eml.triage", "copy_ioc")];
                    if ioc::defanged(val) != ioc::parts(val).1 {
                        menu.push(
                            menu_item(t("menu.copy_defanged"), "eml.triage", "copy_ioc")
                                .args(json!({ "defang": true })),
                        );
                    }
                    if has_osint {
                        menu.push(menu_item(t("menu.reputation"), "osint.reputation", "check_hash"));
                    }
                    menus.push(menu);
                }

                widgets.push(table(cols, rows).row_ids(row_ids).row_menus(menus));
            }
        }
        window(t("iocs.title"), widgets)
    }

    /// Put one indicator on the clipboard — its value, without the `URL:` the
    /// list labels it with, and defanged if that was asked for — and say whether
    /// it got there. `params`: `{ id, defang? }`.
    fn copy_ioc(&self, params: &Value, has_osint: bool, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");
        let defang = params.get("defang").and_then(Value::as_bool).unwrap_or(false);
        let ioc = id
            .parse::<usize>()
            .ok()
            .and_then(|i| self.last_scan.get("iocs")?.as_array()?.get(i)?.as_str());
        let Some(ioc) = ioc else {
            return notice(self.view_iocs(has_osint, lang), "error", t("errors.not_found"));
        };
        let text = if defang { ioc::defanged(ioc) } else { ioc::parts(ioc).1.to_string() };
        if clipboard::copy_to_clipboard(&text) {
            // What kind was copied, not what it was: the log is not where a
            // phishing link should be written out a second time.
            host.log(&format!("eml: copied an indicator ({})", ioc::parts(ioc).0));
            let said = if defang { t("notice.copied_defanged") } else { t("notice.copied") };
            notice(self.view_iocs(has_osint, lang), "ok", said)
        } else {
            notice(self.view_iocs(has_osint, lang), "error", t("notice.no_clipboard"))
        }
    }

    /// Why a rule fired, as the analyst reads it.
    ///
    /// A rule carries its own title in each language it was written in:
    /// the one asked for, English failing that, and the rule's name failing
    /// both — a rule nobody titled is still listed.
    fn reason_text(&self, trigger: &Value, lang: &str) -> String {
        let title = |l: &str| trigger.get("title")?.get(l)?.as_str().map(str::to_string);
        let said = title(lang)
            .or_else(|| title("en"))
            .or_else(|| trigger.get("id").and_then(Value::as_str).map(str::to_string))
            // A scan from before the rules, still held in the tab's state.
            .or_else(|| trigger.get("key").and_then(Value::as_str).map(|k| catalog().tr(lang, k)))
            .unwrap_or_default();
        // A rule of the user's own says so, on the screen and in a report.
        if trigger.get("custom").and_then(Value::as_bool).unwrap_or(false) {
            return format!("{said} {}", catalog().tr(lang, "ui.custom_mark"));
        }
        said
    }

    /// An attachment's note, as the analyst reads it.
    ///
    /// The rule that marked the attachment wrote it, in each of its languages.
    /// An attachment no rule held of says so with a key of this module's own.
    fn note_text(&self, note: Option<&Value>, lang: &str) -> String {
        match note {
            Some(n) if n.get("text").is_some() => {
                let said = |l: &str| n.get("text")?.get(l)?.as_str().map(str::to_string);
                said(lang).or_else(|| said("en")).unwrap_or_default()
            }
            Some(n) if n.is_object() => {
                let text = catalog().tr(lang, n.get("key").and_then(Value::as_str).unwrap_or(""));
                match n.get("arg").and_then(Value::as_str) {
                    Some(arg) => text.replace("{}", arg),
                    None => text,
                }
            }
            // A scan taken before this build, still held in the tab's state.
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        }
    }

    fn view_atts(&self, has_osint: bool, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let mut widgets = vec![
            row(vec![button(t("ui.back"), "eml.triage", "dashboard")]),
            separator(),
            label(t("atts.title")).heading(), 
            separator()
        ];
        
        let cols = vec![t("atts.filename"), t("atts.size"), t("atts.hash"), t("atts.note")];
        let mut rows = Vec::new();
        let mut row_ids = Vec::new();

        if let Some(atts) = self.last_scan.get("attachments").and_then(Value::as_array) {
            for (i, att) in atts.iter().enumerate() {
                rows.push(vec![
                    att.get("filename").and_then(Value::as_str).unwrap_or("").to_string(),
                    att.get("size").and_then(Value::as_u64).unwrap_or(0).to_string(),
                    att.get("hash").and_then(Value::as_str).unwrap_or("").to_string(),
                    self.note_text(att.get("note"), lang),
                ]);
                row_ids.push(i.to_string());
            }
        }

        let mut menu = vec![
            menu_item(t("menu.save"), "eml.triage", "save_file"),
            menu_item(t("menu.strings"), "eml.triage", "extract_strings").open_in_tab()
        ];
        if has_osint { menu.push(menu_item(t("menu.reputation"), "eml.triage", "check_reputation")); }

        widgets.push(table(cols, rows).row_ids(row_ids).row_menu(menu));
        window(t("atts.title"), widgets)
    }

    fn run_strings(&self, params: &Value, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");

        if let Some(att) = self.last_attachments.get(id) {
            let b64 = att.get("body_b64").and_then(Value::as_str).unwrap_or("");
            match STANDARD.decode(b64) {
                Ok(bytes) => {
                    let mut widgets = vec![label(t("ui.strings")).heading(), separator()];
                    let extracted = parser::extract_strings(&bytes);
                    let joined = extracted.into_iter().take(1000).collect::<Vec<String>>().join("\n");
                    widgets.push(label(joined).mono()); 
                    window(t("ui.output"), widgets)
                },
                Err(e) => self.dead_end(lang, format!("{} {}", t("errors.decode"), e)),
            }
        } else {
            self.dead_end(lang, t("errors.not_found"))
        }
    }

    fn check_reputation(&self, params: &Value, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");
        
        let hash = if let Some(att) = self.last_attachments.get(id) {
            att.get("hash").and_then(Value::as_str).unwrap_or("")
        } else if let Some(iocs) = self.last_scan.get("iocs").and_then(Value::as_array) {
            if let Ok(idx) = id.parse::<usize>() {
                if let Some(ioc) = iocs.get(idx).and_then(Value::as_str) {
                    let parts: Vec<&str> = ioc.split(": ").collect();
                    if parts.len() > 1 { parts[1] } else { ioc }
                } else { "" }
            } else { "" }
        } else { "" };

        if hash.is_empty() {
            return self.dead_end(lang, t("errors.not_found"));
        }
        
        match host.call("osint.reputation", "check_hash", json!({ "hash": hash })) {
            // The provider answers with a screen of its own — show it as it is.
            Ok(res) if res.get("widgets").is_some() => res,
            // ...or with nothing, which used to render as an empty window: the
            // analyst clicked "Check OSINT" and the screen went blank, which
            // reads as "clean" when it means "no answer".
            Ok(res) if res.is_null() => notice(
                self.view_atts(true, lang),
                "warning",
                t("errors.osint_empty"),
            ),
            // Anything else is data without a screen: show it rather than drop it.
            Ok(res) => window(
                t("menu.reputation"),
                vec![label(res.to_string()).mono()],
            ),
            Err(e) => self.dead_end(lang, format!("OSINT: {e}")),
        }
    }

    fn save_file(&self, params: &Value, host: &Host, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let id = params.get("id").and_then(Value::as_str).unwrap_or("");
        
        let has_osint = host.has_capability("osint.reputation");
        let current_view = self.view_atts(has_osint, lang);
        
        let Some(att) = self.last_attachments.get(id) else {
            return notice(current_view, "error", t("errors.not_found"));
        };

        // Decode before asking where to put it — no reason to raise a dialog
        // for bytes that cannot be written.
        let b64 = att.get("body_b64").and_then(Value::as_str).unwrap_or("");
        let bytes = match STANDARD.decode(b64) {
            Ok(bytes) => bytes,
            Err(e) => {
                return notice(current_view, "error", format!("{} {}", t("errors.decode"), e));
            }
        };

        // The attachment does not choose where it lands. Its declared name is
        // only a suggestion for the dialog; the path written is the one the
        // user picked, which is what `filesystem = ["<user-selected>"]` in
        // limen.toml promises. `None` means they cancelled.
        let declared = att.get("filename").and_then(Value::as_str).unwrap_or("dump.bin");
        let Some(dest) = host.save_file(&safe_name(declared)) else {
            return notice(current_view, "warning", t("errors.fs_cancelled"));
        };

        match std::fs::write(&dest, bytes) {
            Ok(_) => notice(current_view, "ok", format!("{} {}", t("errors.fs_success"), dest)),
            Err(e) => notice(current_view, "error", format!("{} {}", t("errors.fs_error"), e)),
        }
    }
}

export_module!(EmlAnalyzer);


#[cfg(test)]
mod tests;
