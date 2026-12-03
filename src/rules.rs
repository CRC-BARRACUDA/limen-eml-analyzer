//! The rules: what about a message is worth points, said in files.
//!
//! A rule is a name, a condition over the [`Facts`] of a message and what it is
//! worth when the condition holds. The condition is an expression in CEL — a
//! language made for exactly this, which cannot loop for ever and can reach
//! nothing but what it is handed — so a rule is something that can be read,
//! reviewed and replaced without building this module again.
//!
//! ```toml
//! schema = 1
//!
//! [[rule]]
//! id    = "auth.spf"
//! title = { en = "SPF check failed", uk = "Перевірку SPF не пройдено" }
//! score = 15
//! when  = 'auth.spf != "pass"'
//!
//! [[rule]]
//! id    = "text.pressure"
//! title = { en = "Words of pressure" }
//! score = { each = 2, of = 'count_any(lower(headers.subject), "pressure_words")' }
//! ```
//!
//! A rule may be held against each attachment in turn rather than against the
//! message as a whole. It then sees that attachment as `a`, gives its points
//! once for every attachment it holds of, and what it says is written beside
//! each of them:
//!
//! ```toml
//! [[rule]]
//! id     = "attachment.hidden_in_archive"
//! title  = { en = "A program hidden inside an archive" }
//! over   = "attachments"
//! score  = 100
//! when   = 'a.inner.exists(n, names_any(n, "dangerous_ext"))'
//! note   = { en = "SUSPICIOUS (Hidden: {})" }
//! detail = 'a.inner.filter(n, names_any(n, "dangerous_ext"))[0]'
//! ```
//!
//! Lists — the extensions, the hosts, the words — are text files beside the
//! rules, one entry a line, and a rule names the list it means. Adding a host
//! is a line in a file.
//!
//! What a condition may call, beyond what CEL has of its own:
//!
//! | | |
//! |---|---|
//! | `lower(s)` | lower case, in any alphabet |
//! | `in_list(s, "list")` | `s` is an entry of the list |
//! | `has_any(s, "list")` | an entry of the list appears somewhere in `s` |
//! | `count_any(s, "list")` | how many entries of the list appear in `s` |
//! | `ends_any(s, "list")` | `s` ends with an entry of the list |
//! | `names_any(s, "list")` | a word of `s` ends with an entry: a file name in a line of text |
//! | `count_each(texts, "list")` | `count_any` of each text, added up |
//! | `like_any(s, "list")` | as `has_any`, seeing through a symbol or a look-alike letter: `Z!mbra`, `Мicrosoft` |
//! | `swapped(s)` | a `!`, `\|` or `$` stands between two letters of `s` |
//! | `host_in(host, "list")` | the host is an entry, or a subdomain of one |
//! | `registrable(host)` | `mail.example.co.uk` → `example.co.uk` |
//! | `carries(s, address)` | `s` holds the address, plainly or as base64 |

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use cel::extractors::Arguments;
use cel::{Context, Env, ExecutionError, Program, RuntimeOptions, Value as Cel};
use serde::Deserialize;

use crate::facts::{self, Facts};
use crate::links;

/// How many steps of `exists`, `all`, `map` and `filter` one condition may
/// take. A message has a few dozen links and a few thousand strings; a
/// condition that needs more than this is wrong, not thorough.
const MAX_ITERATIONS: u64 = 200_000;

/// The points at which a rule is shown as critical when it does not say.
const CRITICAL_FROM: u32 = 50;

/// Named lists of lower-case entries.
type Lists = HashMap<String, Vec<String>>;

#[derive(Deserialize)]
struct Pack {
    /// The shape of the facts these rules were written for.
    #[serde(default)]
    schema: Option<u32>,
    #[serde(default, rename = "rule")]
    rules: Vec<Raw>,
}

#[derive(Deserialize)]
struct Raw {
    id: String,
    #[serde(default)]
    title: BTreeMap<String, String>,
    score: RawScore,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    when: Option<String>,
    /// `attachments`: held against each one, as `a`.
    #[serde(default)]
    over: Option<String>,
    /// What is written beside the attachment, with `{}` where `detail` goes.
    #[serde(default)]
    note: BTreeMap<String, String>,
    #[serde(default)]
    detail: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawScore {
    Fixed(u32),
    Each {
        each: u32,
        of: String,
        #[serde(default)]
        max: Option<u32>,
    },
}

enum Score {
    Fixed(u32),
    /// So many points for each of something counted.
    Each { each: u32, of: Program, max: Option<u32> },
}

struct Rule {
    id: String,
    title: BTreeMap<String, String>,
    severity: Option<String>,
    when: Option<Program>,
    score: Score,
    over_attachments: bool,
    note: BTreeMap<String, String>,
    detail: Option<Program>,
    /// One of the user's own, not the team's.
    custom: bool,
}

/// An attachment a rule held of.
#[derive(Debug, Clone, PartialEq)]
pub struct Marked {
    /// Its place among the message's attachments.
    pub at: usize,
    /// What the rule's `detail` came to for it: the name found inside, the
    /// address linked to.
    pub detail: String,
}

/// One rule that held of a message.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub id: String,
    /// What it is called, by language.
    pub title: BTreeMap<String, String>,
    pub pts: u32,
    /// `critical` or `warning`.
    pub severity: String,
    /// What is written beside an attachment this rule held of, by language.
    /// Empty for a rule that has nothing of its own to say there.
    pub note: BTreeMap<String, String>,
    /// The attachments it held of, for a rule held against each.
    pub marked: Vec<Marked>,
    /// A rule of the user's own, not the team's: said wherever it is shown.
    pub custom: bool,
}

impl Hit {
    /// The title in `lang`, in English failing that, and the rule's own name
    /// failing both — a rule nobody titled is still shown.
    pub fn title_in(&self, lang: &str) -> &str {
        self.title
            .get(lang)
            .or_else(|| self.title.get("en"))
            .map_or(self.id.as_str(), String::as_str)
    }

    /// What to write beside an attachment this rule held of: its note, or its
    /// title when it has none, with the detail put in.
    pub fn note_in(&self, lang: &str, detail: &str) -> String {
        let note = self
            .note
            .get(lang)
            .or_else(|| self.note.get("en"))
            .map_or_else(|| self.title_in(lang), String::as_str);
        if note.contains("{}") {
            note.replace("{}", detail)
        } else if detail.is_empty() {
            note.to_string()
        } else {
            format!("{note}: {detail}")
        }
    }
}

/// A rule as a test reads it: name, title, note, whether the note takes a
/// detail, and whether it is held over attachments.
#[cfg(test)]
pub type Described<'a> = (&'a str, &'a BTreeMap<String, String>, &'a BTreeMap<String, String>, bool, bool);

/// One rule, as a list of the rules shows it.
pub struct Listed<'a> {
    pub id: &'a str,
    pub title: &'a BTreeMap<String, String>,
    /// `15`, or `2 × n` for a rule that counts.
    pub points: String,
    pub custom: bool,
}

/// What the rules made of a message.
#[derive(Debug, Clone, Default)]
pub struct Verdict {
    /// Out of a hundred.
    pub score: u32,
    pub hits: Vec<Hit>,
    /// Rules that could not be evaluated, and why. A rule that fails is a rule
    /// that did not fire, and somebody should be told.
    pub problems: Vec<String>,
}

/// A set of rules, ready to be held against messages.
pub struct RuleSet {
    env: Arc<Env>,
    rules: Vec<Rule>,
    lists: Arc<Lists>,
    /// What was wrong with the files, found while loading them.
    problems: Vec<String>,
}

/// The rules this module is built with.
pub(crate) const PACKS: [(&str, &str); 7] = [
    ("auth", include_str!("../rules/auth.toml")),
    ("sender", include_str!("../rules/sender.toml")),
    ("text", include_str!("../rules/text.toml")),
    ("links", include_str!("../rules/links.toml")),
    ("html", include_str!("../rules/html.toml")),
    ("attachments", include_str!("../rules/attachments.toml")),
    ("mailbox", include_str!("../rules/mailbox.toml")),
];

/// ...and the lists they name.
pub(crate) const LISTS: [(&str, &str); 19] = [
    ("act_now", include_str!("../rules/lists/act_now.txt")),
    ("app_hosting_hosts", include_str!("../rules/lists/app_hosting_hosts.txt")),
    ("archive_ext", include_str!("../rules/lists/archive_ext.txt")),
    ("blocklist_symbols", include_str!("../rules/lists/blocklist_symbols.txt")),
    ("credential_asks", include_str!("../rules/lists/credential_asks.txt")),
    ("credential_objects", include_str!("../rules/lists/credential_objects.txt")),
    ("dangerous_ext", include_str!("../rules/lists/dangerous_ext.txt")),
    ("file_storage_hosts", include_str!("../rules/lists/file_storage_hosts.txt")),
    ("hidden_css", include_str!("../rules/lists/hidden_css.txt")),
    ("hidden_ext", include_str!("../rules/lists/hidden_ext.txt")),
    ("legacy_office_ext", include_str!("../rules/lists/legacy_office_ext.txt")),
    ("macro_ext", include_str!("../rules/lists/macro_ext.txt")),
    ("mail_brand_domains", include_str!("../rules/lists/mail_brand_domains.txt")),
    ("mail_brands", include_str!("../rules/lists/mail_brands.txt")),
    ("mailbox_threats", include_str!("../rules/lists/mailbox_threats.txt")),
    ("page_ext", include_str!("../rules/lists/page_ext.txt")),
    ("password_words", include_str!("../rules/lists/password_words.txt")),
    ("payload_ext", include_str!("../rules/lists/payload_ext.txt")),
    ("pressure_words", include_str!("../rules/lists/pressure_words.txt")),
];

impl RuleSet {
    /// The rules this module is built with, and nothing else.
    pub fn builtin() -> RuleSet {
        RuleSet::from_sources(&PACKS, &LISTS)
    }

    /// Build a set from packs of rules and lists, each named for the messages
    /// about it. Later packs add to earlier ones and cannot replace them: a
    /// rule whose name is taken is left out, and said to have been.
    pub fn from_sources(packs: &[(&str, &str)], lists: &[(&str, &str)]) -> RuleSet {
        let mut env = Env::stdlib();
        env.set_options(RuntimeOptions::default().with_max_iterations(MAX_ITERATIONS));
        let mut set = RuleSet {
            env: Arc::new(env),
            rules: Vec::new(),
            lists: Arc::new(Lists::new()),
            problems: Vec::new(),
        };
        let mut all = Lists::new();
        for (name, text) in lists {
            all.entry(name.to_string()).or_default().extend(list_entries(text));
        }
        set.lists = Arc::new(all);
        for (name, text) in packs {
            set.add_pack(name, text);
        }
        set
    }

    fn add_pack(&mut self, name: &str, text: &str) {
        let pack: Pack = match toml::from_str(text) {
            Ok(p) => p,
            Err(e) => {
                self.problems.push(format!("{name}: {}", first_line(&e.to_string())));
                return;
            }
        };
        if pack.schema.is_some_and(|s| s > facts::SCHEMA) {
            self.problems.push(format!(
                "{name}: written for facts schema {}, this module has {}",
                pack.schema.unwrap_or(0),
                facts::SCHEMA
            ));
            return;
        }
        let taken: HashSet<String> = self.rules.iter().map(|r| r.id.clone()).collect();
        let mut taken = taken;
        for raw in pack.rules {
            if !taken.insert(raw.id.clone()) {
                self.problems.push(format!("{name}: rule `{}` is already defined", raw.id));
                continue;
            }
            match self.compile(raw) {
                Ok(rule) => self.rules.push(rule),
                Err(why) => self.problems.push(format!("{name}: {why}")),
            }
        }
    }

    fn compile(&self, raw: Raw) -> Result<Rule, String> {
        let program = |what: &str, src: &str| {
            self.env
                .compile(src)
                .map_err(|e| format!("rule `{}`: `{what}` does not parse: {}", raw.id, first_line(&e.to_string())))
        };
        let when = raw.when.as_deref().map(|src| program("when", src)).transpose()?;
        let score = match &raw.score {
            RawScore::Fixed(pts) => {
                if when.is_none() {
                    return Err(format!("rule `{}`: a fixed score needs a `when`", raw.id));
                }
                Score::Fixed(*pts)
            }
            RawScore::Each { each, of, max } => Score::Each {
                each: *each,
                of: program("score.of", of)?,
                max: *max,
            },
        };
        let over_attachments = match raw.over.as_deref() {
            None => false,
            Some("attachments") => true,
            Some(other) => {
                return Err(format!("rule `{}`: cannot be held over `{other}`, only `attachments`", raw.id))
            }
        };
        let detail = raw.detail.as_deref().map(|src| program("detail", src)).transpose()?;
        if detail.is_some() && !over_attachments {
            return Err(format!("rule `{}`: `detail` is for a rule held over attachments", raw.id));
        }
        if let Some(severity) = &raw.severity {
            if !matches!(severity.as_str(), "critical" | "warning") {
                return Err(format!("rule `{}`: severity is `critical` or `warning`", raw.id));
            }
        }
        Ok(Rule {
            id: raw.id,
            title: raw.title,
            severity: raw.severity,
            when,
            score,
            over_attachments,
            note: raw.note,
            detail,
            custom: false,
        })
    }

    /// The user's own rules and lists, on top of the ones held.
    ///
    /// They add and never take away: a rule named as one already held is left
    /// out, and so is a list — a list of the team's is read by the team's
    /// rules, some of them to tell who is *not* suspect, so adding a line to
    /// one could quiet a rule. What is the user's stays the user's: their
    /// rules read their lists, or the team's as they are.
    pub fn with_custom(mut self, packs: &[(String, String)], lists: &[(String, String)]) -> RuleSet {
        let mut all = (*self.lists).clone();
        for (name, text) in lists {
            if all.contains_key(name) {
                self.problems.push(format!("custom/lists/{name}: there is a list of that name already; a custom list needs a name of its own"));
                continue;
            }
            all.insert(name.clone(), list_entries(text));
        }
        self.lists = Arc::new(all);
        let before = self.rules.len();
        for (name, text) in packs {
            self.add_pack(&format!("custom/{name}"), text);
        }
        for rule in &mut self.rules[before..] {
            rule.custom = true;
        }
        self
    }

    /// Every rule held, as a list of them shows it: its name, its title by
    /// language, what it is worth, and whether it is the user's own.
    pub fn listing(&self) -> Vec<Listed<'_>> {
        self.rules
            .iter()
            .map(|r| Listed {
                id: &r.id,
                title: &r.title,
                points: match &r.score {
                    Score::Fixed(pts) => pts.to_string(),
                    Score::Each { each, max: Some(max), .. } => format!("{each} × n, ≤ {max}"),
                    Score::Each { each, max: None, .. } => format!("{each} × n"),
                },
                custom: r.custom,
            })
            .collect()
    }

    /// How many of the rules held are the user's own.
    pub fn custom(&self) -> usize {
        self.rules.iter().filter(|r| r.custom).count()
    }

    /// What was wrong with the rule files themselves.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// The names of the rules held, in the order they are evaluated.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn ids(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.id.as_str()).collect()
    }

    /// Each rule as it would be shown: its name, title, note, and whether the
    /// note has a detail to put in.
    #[cfg(test)]
    pub fn described(&self) -> Vec<Described<'_>> {
        self.rules
            .iter()
            .map(|r| (r.id.as_str(), &r.title, &r.note, r.detail.is_some(), r.over_attachments))
            .collect()
    }

    /// Hold every rule against a message.
    pub fn evaluate(&self, facts: &Facts) -> Verdict {
        let mut verdict = Verdict {
            problems: self.problems.clone(),
            ..Default::default()
        };
        let context = match self.context(facts) {
            Ok(c) => c,
            Err(why) => {
                verdict.problems.push(why);
                return verdict;
            }
        };
        let mut total = 0u32;
        for rule in &self.rules {
            let fired = if rule.over_attachments {
                fire_over(rule, &context, facts)
            } else {
                fire(rule, &context).map(|pts| (pts, Vec::new()))
            };
            match fired {
                Ok((0, _)) => {}
                Ok((pts, marked)) => {
                    total = total.saturating_add(pts);
                    // By what one attachment is worth, not by how many there
                    // were: two old Word documents are two warnings, not one
                    // critical finding.
                    let each = pts / marked.len().max(1) as u32;
                    verdict.hits.push(Hit {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        pts,
                        severity: rule.severity.clone().unwrap_or_else(|| {
                            if each >= CRITICAL_FROM { "critical" } else { "warning" }.to_string()
                        }),
                        note: rule.note.clone(),
                        marked,
                        custom: rule.custom,
                    });
                }
                Err(why) => verdict.problems.push(format!("rule `{}`: {why}", rule.id)),
            }
        }
        verdict.score = total.min(100);
        verdict
    }

    fn context(&self, facts: &Facts) -> Result<Context<'static, 'static>, String> {
        let mut context = Context::with_env(self.env.clone());
        let bad = |e: cel::SerializationError| format!("the facts could not be handed to the rules: {e}");
        context.add_variable("headers", &facts.headers).map_err(bad)?;
        context.add_variable("auth", &facts.auth).map_err(bad)?;
        context.add_variable("filters", &facts.filters).map_err(bad)?;
        context.add_variable("body", &facts.body).map_err(bad)?;
        context.add_variable("links", &facts.links).map_err(bad)?;
        context.add_variable("attachments", &facts.attachments).map_err(bad)?;
        context.add_variable("iocs", &facts.iocs).map_err(bad)?;
        self.add_functions(&mut context).map_err(|e| e.to_string())?;
        Ok(context)
    }

    fn add_functions(&self, context: &mut Context) -> Result<(), cel::DeclarationError> {
        context.add_function("lower", |Arguments(args): Arguments| {
            Ok::<Cel, ExecutionError>(Cel::String(Arc::new(text(&args, 0, "lower")?.to_lowercase())))
        })?;
        context.add_function("registrable", |Arguments(args): Arguments| {
            Ok::<Cel, ExecutionError>(Cel::String(Arc::new(links::registrable(text(&args, 0, "registrable")?))))
        })?;
        context.add_function("carries", |Arguments(args): Arguments| {
            let (hay, address) = (text(&args, 0, "carries")?, text(&args, 1, "carries")?);
            Ok::<Cel, ExecutionError>(Cel::Bool(links::carries(hay, address)))
        })?;

        // The ones that look something up in a list. Each is handed the lists
        // themselves, and a list nobody defined is an error rather than an
        // empty one: a rule that names `dangerous_ext` and is quietly checked
        // against nothing is a rule that never fires and never says so.
        context.add_function("swapped", |Arguments(args): Arguments| {
            Ok::<Cel, ExecutionError>(Cel::Bool(swapped(text(&args, 0, "swapped")?)))
        })?;

        type Lookup = fn(&str, &[String]) -> Cel;
        let lookups: [(&'static str, Lookup); 7] = [
            ("like_any", |s, list| Cel::Bool(list.iter().any(|e| reads_as(s, e)))),
            ("names_any", |s, list| {
                Cel::Bool(
                    s.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '|'))
                        .any(|word| list.iter().any(|e| word.ends_with(e.as_str()))),
                )
            }),
            ("in_list", |s, list| Cel::Bool(list.iter().any(|e| e == s))),
            ("has_any", |s, list| Cel::Bool(list.iter().any(|e| s.contains(e.as_str())))),
            ("count_any", |s, list| {
                Cel::Int(list.iter().filter(|e| s.contains(e.as_str())).count() as i64)
            }),
            ("ends_any", |s, list| Cel::Bool(list.iter().any(|e| s.ends_with(e.as_str())))),
            ("host_in", |s, list| {
                Cel::Bool(list.iter().any(|e| {
                    s == e || s.strip_suffix(e.as_str()).is_some_and(|rest| rest.ends_with('.'))
                }))
            }),
        ];
        for (name, lookup) in lookups {
            let lists = self.lists.clone();
            context.add_function(name, move |Arguments(args): Arguments| {
                let subject = text(&args, 0, name)?.to_lowercase();
                let which = text(&args, 1, name)?;
                let list = lists
                    .get(which)
                    .ok_or_else(|| ExecutionError::function_error(name, format!("there is no list `{which}`")))?;
                Ok::<Cel, ExecutionError>(lookup(&subject, list))
            })?;
        }
        let lists = self.lists.clone();
        context.add_function("count_each", move |Arguments(args): Arguments| {
            let which = text(&args, 1, "count_each")?;
            let list = lists
                .get(which)
                .ok_or_else(|| ExecutionError::function_error("count_each", format!("there is no list `{which}`")))?;
            let Some(Cel::List(texts)) = args.first() else {
                return Err(ExecutionError::function_error("count_each", "argument 1 is not a list of texts"));
            };
            let mut n = 0;
            for t in texts.iter() {
                let Cel::String(t) = t else {
                    return Err(ExecutionError::function_error("count_each", "argument 1 is not a list of texts"));
                };
                let t = t.to_lowercase();
                n += list.iter().filter(|e| t.contains(e.as_str())).count();
            }
            Ok::<Cel, ExecutionError>(Cel::Int(n as i64))
        })?;
        Ok(())
    }
}

/// A rule held against each attachment in turn: its points for every one it
/// holds of, and which those were.
fn fire_over(rule: &Rule, context: &Context, facts: &Facts) -> Result<(u32, Vec<Marked>), String> {
    let mut total = 0u32;
    let mut marked = Vec::new();
    for (at, attachment) in facts.attachments.iter().enumerate() {
        let mut scope = context.new_inner_scope();
        scope.add_variable("a", attachment).map_err(|e| e.to_string())?;
        let pts = fire(rule, &scope)?;
        if pts == 0 {
            continue;
        }
        let detail = match &rule.detail {
            Some(detail) => match detail.execute(&scope).map_err(|e| format!("`detail`: {e}"))? {
                Cel::String(s) => s.to_string(),
                other => return Err(format!("`detail` is not text but {other:?}")),
            },
            None => String::new(),
        };
        total = total.saturating_add(pts);
        marked.push(Marked { at, detail });
    }
    Ok((total, marked))
}

/// The points a rule gives this message: none when it does not hold.
fn fire(rule: &Rule, context: &Context) -> Result<u32, String> {
    if let Some(when) = &rule.when {
        match when.execute(context).map_err(|e| e.to_string())? {
            Cel::Bool(true) => {}
            Cel::Bool(false) => return Ok(0),
            other => return Err(format!("`when` is not a yes or a no but {other:?}")),
        }
    }
    match &rule.score {
        Score::Fixed(pts) => Ok(*pts),
        Score::Each { each, of, max } => {
            let n = match of.execute(context).map_err(|e| e.to_string())? {
                Cel::Int(n) => n.max(0) as u64,
                Cel::UInt(n) => n,
                other => return Err(format!("`score.of` is not a count but {other:?}")),
            };
            let pts = (n.saturating_mul(*each as u64)).min(u32::MAX as u64) as u32;
            Ok(max.map_or(pts, |m| pts.min(m)))
        }
    }
}

/// Whether `entry` can be read somewhere in `text` by somebody who is not
/// looking closely: every letter is itself, a letter of another alphabet drawn
/// the same way, or a mark standing where a letter belongs.
///
/// `z!mbra` reads as `zimbra`, `m1crosoft` and `мicrosoft` — the first letter
/// Cyrillic — as `microsoft`. Both are lower case already.
fn reads_as(text: &str, entry: &str) -> bool {
    let text: Vec<char> = text.chars().map(latin_twin).collect();
    let entry: Vec<char> = entry.chars().collect();
    if entry.is_empty() || text.len() < entry.len() {
        return false;
    }
    text.windows(entry.len()).any(|window| {
        window.iter().zip(&entry).all(|(seen, wanted)| {
            seen == wanted || (wanted.is_alphabetic() && !seen.is_alphabetic() && !seen.is_whitespace())
        })
    })
}

/// The Latin letter a Cyrillic or Greek one is drawn as, or the letter itself.
fn latin_twin(c: char) -> char {
    match c {
        'а' | 'α' => 'a',
        'в' | 'β' => 'b',
        'с' => 'c',
        'е' | 'ε' => 'e',
        'н' => 'h',
        'і' | 'ι' | 'ı' => 'i',
        'к' | 'κ' => 'k',
        'м' => 'm',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'т' | 'τ' => 't',
        'х' | 'χ' => 'x',
        'у' => 'y',
        other => other,
    }
}

/// Whether a mark stands between two letters where a letter belongs: `Z!mbra`,
/// `norep!y`, `pa$$word`.
///
/// Only the marks that are drawn like letters and have no business inside a
/// word. A full stop, a hyphen, an apostrophe and an ampersand all do —
/// `o'brien`, `at&t`, `jean-luc` — and a mark at the end of a word is
/// punctuation.
fn swapped(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    chars.windows(3).any(|w| {
        matches!(w[1], '!' | '|' | '$' | '¡') && w[0].is_alphabetic() && (w[2].is_alphabetic() || w[2] == w[1])
    }) && chars.windows(2).any(|w| matches!(w[0], '!' | '|' | '$' | '¡') && w[1].is_alphabetic())
}

/// Argument `at` of a function, which must be text.
fn text<'a>(args: &'a [Cel], at: usize, function: &str) -> Result<&'a str, ExecutionError> {
    match args.get(at) {
        Some(Cel::String(s)) => Ok(s.as_str()),
        Some(other) => Err(ExecutionError::function_error(
            function,
            format!("argument {} is not text but {other:?}", at + 1),
        )),
        None => Err(ExecutionError::function_error(
            function,
            format!("argument {} is missing", at + 1),
        )),
    }
}

/// The entries of a list file: one a line, lower case, `#` to the end of the
/// line a comment.
fn list_entries(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim().to_lowercase())
        .filter(|line| !line.is_empty())
        .collect()
}

fn first_line(s: &str) -> &str {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or(s).trim()
}
