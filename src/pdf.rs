//! Turns the report into a PDF by driving a Chromium-family browser that is
//! already installed. Nothing is downloaded and the browser runs offline
//! against a local file, in a throwaway profile.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long the browser may take to print. A very large report can take longer.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// Why [`print`] produced no PDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The browser could not be started, failed, or wrote nothing.
    Failed,
    /// The browser took longer than [`TIMEOUT`] and was stopped.
    TimedOut,
}

/// What [`find_browser`] found.
#[derive(Debug, PartialEq)]
pub struct Found {
    pub browser: Option<PathBuf>,
    /// `SHIPSHAPE_BROWSER` named something that is not a file, so it was not used and
    /// the usual places were searched instead.
    pub bad_override: Option<PathBuf>,
}

/// A Chromium-family browser: `SHIPSHAPE_BROWSER` if it names one, else the usual places.
pub fn find_browser() -> Found {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "other"
    };
    let path_dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    let local = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()).map(PathBuf::from);
    choose(std::env::var_os("SHIPSHAPE_BROWSER"), &candidates(os, local.as_deref(), &path_dirs))
}

/// `SHIPSHAPE_BROWSER` first, unless it is empty (an unset CI variable often expands to
/// that) or not a file; then the first candidate that exists.
fn choose(override_value: Option<OsString>, candidates: &[PathBuf]) -> Found {
    let mut bad_override = None;
    if let Some(value) = override_value.filter(|v| !v.to_string_lossy().trim().is_empty()) {
        let path = PathBuf::from(value);
        if let Some(program) = resolve(&path) {
            return Found { browser: Some(program), bad_override: None };
        }
        bad_override = Some(path);
    }
    Found { browser: candidates.iter().find(|p| p.is_file()).cloned(), bad_override }
}

/// The program itself: a file, or on macOS the executable inside an `.app` bundle
/// (`/Applications/Google Chrome.app` -> `.../Contents/MacOS/Google Chrome`).
fn resolve(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")) {
        let inner = path.join("Contents").join("MacOS").join(path.file_stem()?);
        return inner.is_file().then_some(inner);
    }
    None
}

/// Where a Chromium-family browser usually is on `os` ("macos", "windows" or anything
/// else), then the same browsers by name in each `PATH` directory.
fn candidates(os: &str, local_app_data: Option<&Path>, path_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match os {
        "macos" => [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
        .iter()
        .map(PathBuf::from)
        .collect(),
        "windows" => [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application\brave.exe",
        ]
        .iter()
        .map(PathBuf::from)
        .collect(),
        _ => Vec::new(),
    };
    // Per-user installs on Windows.
    if let (Some(local), "windows") = (local_app_data, os) {
        for rest in [
            r"Google\Chrome\Application\chrome.exe",
            r"BraveSoftware\Brave-Browser\Application\brave.exe",
            r"Chromium\Application\chrome.exe",
        ] {
            out.push(local.join(rest));
        }
    }
    let names: &[&str] = if os == "windows" {
        &["chrome.exe", "msedge.exe", "brave.exe", "chromium.exe"]
    } else {
        &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"]
    };
    out.extend(path_dirs.iter().flat_map(|dir| names.iter().map(move |n| dir.join(n))));
    out
}

/// Print `html` (a local file) to `pdf`. Leaves nothing behind if the browser fails or
/// takes too long.
pub fn print(browser: &Path, html: &Path, pdf: &Path, profile: &Path) -> Result<(), Failure> {
    let _ = std::fs::remove_file(pdf);
    let spawned = Command::new(browser)
        .arg("--headless=new")
        .arg("--disable-gpu")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-extensions")
        // Keep the browser itself off the network: no update checks, sync or reporting.
        .arg("--disable-background-networking")
        .arg("--disable-component-update")
        .arg("--disable-sync")
        .arg("--disable-default-apps")
        .arg("--no-pings")
        .arg("--no-pdf-header-footer")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg(format!("--print-to-pdf={}", pdf.display()))
        .arg(file_url(html))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        return Err(Failure::Failed);
    };
    let started = Instant::now();
    let finished = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(_)) => break Err(Failure::Failed),
            Ok(None) if started.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(Failure::TimedOut);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => break Err(Failure::Failed),
        }
    };
    let _ = std::fs::remove_dir_all(profile);
    let written = std::fs::metadata(pdf).map(|m| m.len() > 0).unwrap_or(false);
    let result = finished.and(if written { Ok(()) } else { Err(Failure::Failed) });
    if result.is_err() {
        let _ = std::fs::remove_file(pdf);
    }
    result
}

/// `file://` URL for an absolute path, percent-encoding what a URL cannot carry.
pub fn file_url(path: &Path) -> String {
    let mut out = String::from("file://");
    for byte in path.to_string_lossy().replace('\\', "/").bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' | b':' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory with an empty file at each of `files`, removed when dropped.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(name: &str, files: &[&str]) -> Scratch {
            let dir = std::env::temp_dir().join(format!("shipshape-pdf-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for f in files {
                let path = dir.join(f);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, "").unwrap();
            }
            Scratch(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_bad_override_falls_back_and_says_so() {
        // Q20: an empty or wrong SHIPSHAPE_BROWSER hid the browser that was installed.
        let tmp = Scratch::new("override", &["chrome", "Google Chrome.app/Contents/MacOS/Google Chrome"]);
        let installed = vec![tmp.0.join("missing"), tmp.0.join("chrome")];
        let found = |value: Option<&str>| choose(value.map(OsString::from), &installed);

        assert_eq!(found(None), Found { browser: Some(tmp.0.join("chrome")), bad_override: None });
        assert_eq!(found(Some("")), Found { browser: Some(tmp.0.join("chrome")), bad_override: None });
        assert_eq!(found(Some("  ")), Found { browser: Some(tmp.0.join("chrome")), bad_override: None });
        assert_eq!(
            found(Some("/nonexistent/chrome")),
            Found { browser: Some(tmp.0.join("chrome")), bad_override: Some(PathBuf::from("/nonexistent/chrome")) }
        );
        // A directory is not a program; with nothing installed there is no browser.
        let dir = tmp.0.to_str().unwrap();
        assert_eq!(choose(Some(dir.into()), &[]), Found { browser: None, bad_override: Some(tmp.0.clone()) });
        // A macOS app bundle means the program inside it.
        let bundle = tmp.0.join("Google Chrome.app");
        let inner = bundle.join("Contents/MacOS/Google Chrome");
        assert_eq!(choose(Some(bundle.into_os_string()), &installed), Found { browser: Some(inner), bad_override: None });
        // A file named in the override wins over what is installed.
        let own = tmp.0.join("chrome");
        assert_eq!(choose(Some(own.clone().into_os_string()), &[]), Found { browser: Some(own), bad_override: None });
    }

    #[test]
    fn brave_and_chromium_are_found_on_windows() {
        // Q7: only Chrome and Edge were looked for, and PATH names had no `.exe`.
        let has = |list: &[PathBuf], needle: &str| list.iter().any(|p| p.to_string_lossy().ends_with(needle));
        let fixed = candidates("windows", None, &[]);
        assert!(has(&fixed, r"BraveSoftware\Brave-Browser\Application\brave.exe"), "{fixed:?}");
        let local = candidates("windows", Some(Path::new(r"C:\Users\a\AppData\Local")), &[]);
        assert!(has(&local, r"Chromium\Application\chrome.exe"), "{local:?}");
        let on_path = candidates("windows", None, &[PathBuf::from("bin")]);
        assert!(on_path.contains(&Path::new("bin").join("brave.exe")), "{on_path:?}");
        assert!(on_path.contains(&Path::new("bin").join("chromium.exe")), "{on_path:?}");
        let linux = candidates("linux", None, &[PathBuf::from("/usr/bin")]);
        assert!(linux.contains(&PathBuf::from("/usr/bin/brave-browser")), "{linux:?}");
        assert!(!has(&linux, ".exe"), "{linux:?}");
    }

    #[test]
    fn file_urls_are_encoded() {
        assert_eq!(file_url(Path::new("/tmp/my reports/a#b?.html")), "file:///tmp/my%20reports/a%23b%3F.html");
    }
}
