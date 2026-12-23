use std::process::Command;

#[test]
fn help_and_version_do_not_attempt_an_audit() {
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["audit", "--help"],
        vec!["audit", "-h"],
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_colossus"))
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8(result.stdout)
            .unwrap()
            .contains("Usage: colossus audit"));
        assert!(result.stderr.is_empty());
    }
    for args in [vec!["--version"], vec!["audit", "--version"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_colossus"))
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout).unwrap().trim(),
            format!("colossus {}", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn unknown_switch_is_not_reported_as_a_missing_value() {
    let result = Command::new(env!("CARGO_BIN_EXE_colossus"))
        .args(["audit", "--unknown"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8(result.stderr)
        .unwrap()
        .contains("unknown option --unknown"));
}

#[cfg(windows)]
#[test]
fn invalid_roots_preserve_explicit_incomplete_report_contract() {
    use std::fs;
    let parent = std::env::temp_dir().join(format!("colossus-invalid-root-{}", std::process::id()));
    fs::create_dir(&parent).unwrap();
    let file = parent.join("file");
    fs::write(&file, b"synthetic").unwrap();
    for invalid in [parent.join("missing"), file] {
        let result = Command::new(env!("CARGO_BIN_EXE_colossus"))
            .args(["audit", "--quiet", "--format", "json", "--root"])
            .arg(&invalid)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["complete"], false);
        assert_eq!(report["artifacts"].as_array().unwrap().len(), 0);
        assert!(report["issues"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["code"] == "invalid_root"));
    }
}

#[test]
fn help_separates_discovery_from_evidence_and_permanent_actions() {
    let help = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_colossus"))
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success() && result.stderr.is_empty());
        String::from_utf8(result.stdout).unwrap()
    };
    let overview = help(&["--help"]);
    assert!(overview.contains("cleanup --help") && !overview.contains("--trusted-key"));
    let audit = help(&["audit", "-h"]);
    assert!(audit.contains("--trusted-key") && audit.contains("2 incomplete"));
    for action in ["plan", "review", "execute"] {
        let guide = help(&["cleanup", action, "--help"]);
        assert_eq!(guide, help(&["cleanup", "-h"]));
        assert!(guide.contains("No undo") && guide.contains("interactive terminal"));
        assert!(guide.contains("--receipt") && guide.contains("Never automatically retry"));
    }
}
