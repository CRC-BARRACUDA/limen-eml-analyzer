//! The rules this module is built with are not its own files: they are the
//! rules repository, pinned as a submodule at `rules-repo/`. This lists what
//! is in it and writes the tables `src/rules.rs` reads, so a pack or a list
//! added there is built in without a line of code here.

use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let rules = root.join("rules-repo").join("rules");
    println!("cargo:rerun-if-changed={}", rules.display());
    println!("cargo:rerun-if-changed={}", rules.join("lists").display());

    let version = rules.join("VERSION");
    if !version.is_file() {
        panic!(
            "\n\nthe rules are not here: {} is missing.\n\
             They are a git submodule. Fetch them with:\n\n    git submodule update --init\n\n",
            version.display()
        );
    }
    println!("cargo:rerun-if-changed={}", version.display());

    let mut out = String::from("// Written by build.rs from rules-repo/rules. Not to be edited.\n");
    out.push_str(&format!("pub(crate) const BUILTIN_VERSION: &str = include_str!({:?});\n", text_of(&version)));
    out.push_str(&table("PACKS", &rules, "toml"));
    out.push_str(&table("LISTS", &rules.join("lists"), "txt"));
    let to = PathBuf::from(env::var("OUT_DIR").unwrap()).join("builtin_rules.rs");
    fs::write(to, out).unwrap();
}

/// `NAME`: every `*.ext` in `dir` as `(its name, its text)`, by name — the
/// order a release of the rules is read in.
fn table(name: &str, dir: &Path, ext: &str) -> String {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|e| e == ext) && plain_name(path))
        .collect();
    files.sort();
    let mut out = format!("pub(crate) const {name}: &[(&str, &str)] = &[\n");
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
        let stem = file.file_stem().unwrap().to_string_lossy();
        out.push_str(&format!("    ({:?}, include_str!({:?})),\n", stem, text_of(file)));
    }
    out.push_str("];\n");
    out
}

/// Letters, digits, `_` and `-`: the names a release of the rules may use.
/// Anything else in the folder is not a rule file, there or here.
fn plain_name(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
}

fn text_of(path: &Path) -> String {
    path.to_str().expect("a path that is text").to_string()
}
