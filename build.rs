//! Records the Git commit Shipshape is built from, for `shipshape --version` and findings.json.
//!
//! Only a build inside Shipshape's own Git checkout has a commit: a `.git` directory, or a `.git`
//! file in a worktree or submodule, next to this file. `cargo install --git` and the Homebrew
//! formula build in such a checkout. A source tree without `.git` (the Docker build context, a
//! crate tarball, the GitHub Action, which the runner downloads as a tarball) or a machine
//! without `git` gets no commit, and the build carries on. A parent directory's repository is
//! never asked, so a copy of the source inside another project does not take that project's
//! commit.
//!
//! The result goes to `SHIPSHAPE_BUILD_COMMIT`: twelve hex digits, `-dirty` added when the
//! source differs from that commit, or empty when there is no commit. It is always set, so a
//! variable of that name in the environment of the build cannot stand in for it.

use std::path::{Path, PathBuf};
use std::process::Command;

/// What goes into the binary. A change to these reruns this script, so `-dirty` stays current.
const SOURCES: [&str; 5] = ["src", "assets", "build.rs", "Cargo.toml", "Cargo.lock"];

fn main() {
    let root = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let commit = if root.join(".git").exists() { commit(&root) } else { None };
    if commit.is_some() {
        for source in SOURCES {
            println!("cargo:rerun-if-changed={source}");
        }
        for path in git_files(&root) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    } else {
        // Nothing to watch: a source tree without a commit never gains one between builds.
        println!("cargo:rerun-if-changed=build.rs");
    }
    println!("cargo:rustc-env=SHIPSHAPE_BUILD_COMMIT={}", commit.unwrap_or_default());
}

/// `git` in `root`, ignoring variables that would point it at another repository. None if it
/// cannot run or fails.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok().map(|s| s.trim_end().to_string())
}

fn commit(root: &Path) -> Option<String> {
    let hash = git(root, &["rev-parse", "--short=12", "HEAD"])?;
    // --short=12 gives more digits when twelve are ambiguous.
    if !(12..=64).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Changes to the files that go into the binary only: Cargo's own `.cargo-ok` in a
    // `cargo install --git` checkout, or an edited README, does not make a build dirty.
    // --no-optional-locks: do not refresh the index file while looking.
    let mut status = vec!["--no-optional-locks", "status", "--porcelain", "--"];
    status.extend(SOURCES);
    let dirty = !git(root, &status)?.is_empty();
    Some(if dirty { format!("{hash}-dirty") } else { hash })
}

/// The files that change when HEAD moves: HEAD itself and, on a branch, that branch's ref
/// (loose, packed or in a reftable). Asked of `git` so that a worktree, whose `.git` is a file
/// pointing elsewhere, works too. Only files that exist: Cargo reruns a build script on every
/// build while a watched path is missing.
fn git_files(root: &Path) -> Vec<PathBuf> {
    let mut names = vec!["HEAD".to_string(), "packed-refs".to_string(), "reftable".to_string()];
    if let Some(branch) = git(root, &["symbolic-ref", "-q", "HEAD"]) {
        names.push(branch);
    }
    names
        .iter()
        .filter_map(|name| git(root, &["rev-parse", "--git-path", name]))
        .map(|path| root.join(path))
        .filter(|path| path.exists())
        .collect()
}
