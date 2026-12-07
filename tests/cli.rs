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
}
