//! Runs the built binary the way a shell pipeline would.

#[cfg(unix)]
mod closed_stdout {
    use std::process::{ChildStdin, Command, Output, Stdio};

    /// The write end of a pipe whose reader has already exited, like `shipshape ... | true`
    /// once `true` is gone. Writing to it fails with a broken pipe, every time.
    fn closed_pipe() -> ChildStdin {
        let mut reader = Command::new("true").stdin(Stdio::piped()).spawn().expect("run `true`");
        let writer = reader.stdin.take().expect("a pipe to `true`");
        reader.wait().expect("`true` exits");
        writer
    }

    fn run(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_shipshape"))
            .args(args)
            .env("CI", "true")
            .env_remove("SHIPSHAPE_BROWSER")
            .stdin(Stdio::null())
            .stdout(Stdio::from(closed_pipe()))
            .stderr(Stdio::piped())
            .output()
            .expect("run shipshape")
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("shipshape-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_closed_stdout_keeps_the_fail_on_exit_code() {
        // Q18: printing the report path panicked (101) and replaced the gate's 2.
        let out = scratch("failon");
        let result = run(&["demo", "-q", "--no-pdf", "--fail-on", "high", "--out", out.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(out.join("report.html").is_file(), "{stderr}");
        let _ = std::fs::remove_dir_all(&out);
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(result.status.code(), Some(2), "{stderr}");
        // Also with --quiet, the line printed with it says why.
        assert!(stderr.contains("shipshape: exit status 2 (--fail-on high): ") && stderr.contains("at high or above."), "{stderr}");
    }

    #[test]
    fn the_demo_does_not_suggest_changing_a_real_login() {
        let out = scratch("advice");
        let result = run(&["demo", "--no-pdf", "--out", out.to_str().unwrap()]);
        let _ = std::fs::remove_dir_all(&out);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(stderr.contains("could not be assessed"), "the rest of the summary is there: {stderr}");
        assert!(!stderr.contains("gh auth refresh"), "{stderr}");
    }

    #[test]
    fn a_closed_stdout_is_a_normal_exit() {
        let out = scratch("plain");
        let result = run(&["demo", "-q", "--no-pdf", "--out", out.to_str().unwrap()]);
        let _ = std::fs::remove_dir_all(&out);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(result.status.code(), Some(0), "{stderr}");

        for args in [&["checks"][..], &["checks", "--markdown"][..]] {
            let result = run(args);
            let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
            assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
            assert_eq!(result.status.code(), Some(0), "{args:?}: {stderr}");
        }
    }

    #[test]
    fn sarif_is_json_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let out = scratch("sarif");
        let file = out.join("f.sarif");
        std::fs::create_dir_all(&out).unwrap();
        let result =
            run(&["demo", "--no-open", "--no-pdf", "-q", "--sarif", file.to_str().unwrap(), "--out", out.join("r").to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        assert_eq!(result.status.code(), Some(0), "{stderr}");
        let text = std::fs::read_to_string(&file).expect("the SARIF file is written");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_dir_all(&out);
        let log: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(log["version"], "2.1.0");
        assert_eq!(mode, 0o600);
        assert!(stderr.contains("--baseline"), "warns that unread data may close alerts: {stderr}");

        // --no-open and --out, so a regression neither opens a browser nor writes into the repository.
        let r = out.join("r").to_str().unwrap().to_string();
        let result = run(&["demo", "--no-open", "--no-pdf", "--out", &r, "--sarif", file.to_str().unwrap(), "--sarif-anchor", "../x"]);
        let _ = std::fs::remove_dir_all(&out);
        assert_eq!(result.status.code(), Some(64), "a bad anchor is a usage error");
    }
}

/// What the demo prints and writes, with stdout read.
mod demo_outputs {
    use std::process::{Command, Output, Stdio};

    fn run(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_shipshape"))
            .args(args)
            .env("CI", "true")
            .env_remove("SHIPSHAPE_BROWSER")
            .stdin(Stdio::null())
            .output()
            .expect("run shipshape")
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("shipshape-out-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_sarif_file_that_cannot_be_written_still_names_the_report() {
        let out = scratch("sarif-fail");
        let report = out.join("r");
        // A directory where the SARIF file should go.
        let taken = out.join("taken");
        std::fs::create_dir_all(&taken).unwrap();
        let args = ["demo", "--no-open", "--no-pdf", "-q", "--sarif", taken.to_str().unwrap(), "--out", report.to_str().unwrap()];
        let result = run(&args);
        let (stdout, stderr) = (String::from_utf8_lossy(&result.stdout).into_owned(), String::from_utf8_lossy(&result.stderr).into_owned());
        let written = report.join("report.html").is_file();
        let _ = std::fs::remove_dir_all(&out);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(written && stdout.trim_end().ends_with("report.html"), "the report's path is printed: {stdout:?} {stderr}");
        assert!(stderr.contains("could not write"), "{stderr}");
    }

    #[test]
    fn out_naming_a_file_says_so() {
        let out = scratch("out-file");
        std::fs::create_dir_all(&out).unwrap();
        let file = out.join("a-file");
        std::fs::write(&file, "x").unwrap();
        let result = run(&["demo", "--no-open", "--no-pdf", "-q", "--out", file.to_str().unwrap()]);
        let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&out);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("is a file, not a directory"), "{stderr}");
    }
}

/// `shipshape token` is offline: it runs with no token, no network and no GitHub CLI.
mod token {
    use std::process::{Command, Output, Stdio};

    fn run(args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_shipshape"))
            .args(args)
            .env_clear()
            .env("PATH", "/nonexistent")
            .stdin(Stdio::null())
            .output()
            .expect("run shipshape")
    }

    #[test]
    fn token_prints_a_prefilled_link_offline() {
        let out = run(&["token", "example-org"]);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        let url = stdout
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("https://github.com/settings/personal-access-tokens/new?"))
            .expect("a link");
        assert!(url.contains("&target_name=example-org&expires_in=7&"), "{url}");
        assert!(!url.contains("=write") && !url.contains("=admin"), "{url}");
        assert!(stdout.contains("All repositories"), "{stdout}");
        assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn token_with_a_bad_login_warns_and_leaves_the_owner_out() {
        let out = run(&["token", "bad org"]);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(stderr.starts_with("warning:"), "{stderr}");
        assert!(stdout.contains("https://github.com/settings/personal-access-tokens/new?") && !stdout.contains("target_name"), "{stdout}");
    }
}
