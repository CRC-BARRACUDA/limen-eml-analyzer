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
//! | `host_in(host, "list")` | the host is an entry, or a subdomain of one |
//! | `registrable(host)` | `mail.example.co.uk` → `example.co.uk` |
//! | `carries(s, address)` | `s` holds the address, plainly or as base64 |

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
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

impl RuleSet {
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

    /// Read every `*.toml` in `dir` as a pack and every `lists/*.txt` as a
    /// list, on top of what this set already holds.
    pub fn with_dir(mut self, dir: &Path) -> RuleSet {
        let read = |dir: &Path, ext: &str| -> Vec<(String, String)> {
            let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == ext))
                .filter_map(|p| {
                    let stem = p.file_stem()?.to_string_lossy().into_owned();
                    Some((stem, std::fs::read_to_string(&p).ok()?))
                })
                .collect();
            // In a fixed order, so which of two rules of one name is kept does
            // not depend on how the disk lists them.
            out.sort();
            out
        };
        let mut lists = (*self.lists).clone();
        for (name, text) in read(&dir.join("lists"), "txt") {
            lists.entry(name).or_default().extend(list_entries(&text));
        }
        self.lists = Arc::new(lists);
        for (name, text) in read(dir, "toml") {
            self.add_pack(&name, &text);
        }
        self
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
        })
    }

    /// What was wrong with the rule files themselves.
    pub fn problems(&self) -> &[String] {
        &self.problems
    }

    /// The names of the rules held, in the order they are evaluated.
    pub fn ids(&self) -> Vec<&str> {
        self.rules.iter().map(|r| r.id.as_str()).collect()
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
            match fire(rule, &context) {
                Ok(0) => {}
                Ok(pts) => {
                    total = total.saturating_add(pts);
                    verdict.hits.push(Hit {
                        id: rule.id.clone(),
                        title: rule.title.clone(),
                        pts,
                        severity: rule.severity.clone().unwrap_or_else(|| {
                            if pts >= CRITICAL_FROM { "critical" } else { "warning" }.to_string()
                        }),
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
        type Lookup = fn(&str, &[String]) -> Cel;
        let lookups: [(&'static str, Lookup); 5] = [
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
        Ok(())
    }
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
