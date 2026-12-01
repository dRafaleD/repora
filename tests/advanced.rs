use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::tempdir;

fn run(path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("scan")
        .arg(path)
        .args(args)
        .output()
        .unwrap()
}
fn json(result: &Output) -> serde_json::Value {
    serde_json::from_slice(&result.stdout).unwrap()
}
fn secret(name: &str, value: &str) -> String {
    format!("{name} = '{value}'")
}

#[test]
fn baseline_survives_line_shifts_and_reports_only_new_findings() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.txt");
    let original = secret("password", "syntheticOriginalValue");
    fs::write(&path, &original).unwrap();
    let baseline = dir.path().join("baseline.json");
    let initial = run(
        dir.path(),
        &["--save-baseline", baseline.to_str().unwrap(), "--json"],
    );
    assert_eq!(initial.status.code(), Some(0));
    let fp = json(&initial)["findings"][0]["fingerprint"].clone();
    fs::write(&path, format!("# inserted line\n\n{original}\n")).unwrap();
    let shifted = run(
        dir.path(),
        &[
            "--baseline",
            baseline.to_str().unwrap(),
            "--only-new",
            "--json",
            "--fail-on-findings",
        ],
    );
    assert_eq!(shifted.status.code(), Some(0));
    assert_eq!(json(&shifted)["baseline"]["existing"], 1);
    assert_eq!(json(&shifted)["findings"].as_array().unwrap().len(), 0);
    fs::write(
        dir.path().join("other.txt"),
        secret("api_key", "syntheticNewValue"),
    )
    .unwrap();
    let new = run(
        dir.path(),
        &[
            "--baseline",
            baseline.to_str().unwrap(),
            "--json",
            "--fail-on-findings",
        ],
    );
    let report = json(&new);
    assert_eq!(report["baseline"]["new"], 1);
    assert_eq!(report["findings"][0]["fingerprint"], fp);
    assert!(
        !String::from_utf8(new.stdout)
            .unwrap()
            .contains("syntheticOriginalValue")
    );
    assert!(
        !fs::read_to_string(baseline)
            .unwrap()
            .contains("syntheticOriginalValue")
    );
}

#[test]
fn expired_exceptions_are_visible_and_do_not_suppress() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("config.txt"),
        secret("password", "syntheticExpiryValue"),
    )
    .unwrap();
    fs::write(dir.path().join("guvenlikbakici.toml"),"[[exceptions]]\nrule='hardcoded-secret'\npath='config.txt'\nreason='Temporary fixture'\nexpires='2000-01-01'\n").unwrap();
    let result = run(dir.path(), &["--json", "--fail-on-findings"]);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(
        json(&result)["expired_exceptions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(json(&result)["suppressed"].as_array().unwrap().len(), 0);
    fs::write(dir.path().join("guvenlikbakici.toml"),"[[exceptions]]\nrule='hardcoded-secret'\npath='config.txt'\nreason='Fixture'\nexpires='2000-02-31'\n").unwrap();
    assert_eq!(run(dir.path(), &["--json"]).status.code(), Some(2));
}

#[test]
fn custom_rule_respects_path_and_never_reports_matched_value() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("guvenlikbakici.toml"),"[[custom_rules]]\nid='custom-company-key'\npattern='CORP_[A-Z]{12}'\npath='*.conf'\nseverity='high'\nmessage='Rotate the company credential.'\nexplanation='Company credential pattern matched.'\n").unwrap();
    let value = format!("CORP_{}", "A".repeat(12));
    fs::write(dir.path().join("app.conf"), &value).unwrap();
    fs::write(dir.path().join("outside.txt"), &value).unwrap();
    let result = run(dir.path(), &["--json"]);
    assert_eq!(json(&result)["findings"].as_array().unwrap().len(), 1);
    assert_eq!(json(&result)["findings"][0]["rule"], "custom-company-key");
    assert!(!String::from_utf8(result.stdout).unwrap().contains(&value));
}

#[test]
fn invalid_baselines_and_incomplete_scan_cannot_pass_or_overwrite() {
    let dir = tempdir().unwrap();
    let baseline = dir.path().join("baseline.json");
    fs::write(&baseline, "{}").unwrap();
    assert_eq!(
        run(
            dir.path(),
            &["--baseline", baseline.to_str().unwrap(), "--json"]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run(dir.path(), &["--save-baseline", baseline.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(fs::read_to_string(baseline).unwrap(), "{}");
    fs::write(dir.path().join("binary.bin"), [0, 255]).unwrap();
    let new_baseline = dir.path().join("new.json");
    assert_eq!(
        run(
            dir.path(),
            &[
                "--strict-coverage",
                "--save-baseline",
                new_baseline.to_str().unwrap()
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert!(!new_baseline.exists());
}

#[test]
fn inventories_multi_document_pnpm_yarn_python_and_go_offline() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("pnpm-lock.yaml"),"---\nlockfileVersion: '9.0'\npackages:\n  pnpm@9.1.0:\n    resolution: {integrity: sha512-test}\n---\nlockfileVersion: '9.0'\npackages:\n  lodash@4.17.20:\n    resolution: {integrity: sha512-test}\n").unwrap();
    fs::write(dir.path().join("yarn.lock"),"# yarn lockfile v1\naxios@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/axios/-/axios-1.0.0.tgz#hash\"\n").unwrap();
    fs::write(dir.path().join("uv.lock"),"version=1\n[[package]]\nname='requests'\nversion='2.30.0'\nsource={registry='https://pypi.org/simple'}\n").unwrap();
    fs::write(
        dir.path().join("poetry.lock"),
        "[[package]]\nname='jinja2'\nversion='3.0.0'\n",
    )
    .unwrap();
    fs::write(dir.path().join("requirements.txt"), "flask==2.0.0\n").unwrap();
    fs::write(
        dir.path().join("go.sum"),
        "golang.org/x/text v0.3.0 h1:synthetic\ngolang.org/x/text v0.3.0/go.mod h1:synthetic\n",
    )
    .unwrap();
    let result = run(dir.path(), &["--inventory", "--json"]);
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = json(&result);
    assert_eq!(report["dependencies"].as_array().unwrap().len(), 7);
    assert_eq!(report["dependency_status"], "inventory-only");
    assert_eq!(report["dependencies_checked"], 0);
}

#[test]
fn modern_yarn_and_private_uv_sources_are_distinguished() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("yarn.lock"),"__metadata:\n  version: 8\n\"lodash@npm:^4.17.20\":\n  version: 4.17.20\n  resolution: \"lodash@npm:4.17.20\"\n\"app@workspace:.\":\n  resolution: \"app@workspace:.\"\n").unwrap();
    fs::write(dir.path().join("uv.lock"),"version=1\n[[package]]\nname='internal-package'\nversion='1.0.0'\nsource={registry='https://private.example/simple'}\n").unwrap();
    let result = run(dir.path(), &["--inventory", "--json"]);
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(json(&result)["dependencies"].as_array().unwrap().len(), 1);
    assert_eq!(json(&result)["unsupported_dependencies"], 1);
    assert!(
        !String::from_utf8(result.stdout)
            .unwrap()
            .contains("private.example")
    );
}

fn git(path: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .current_dir(path)
        .args([
            "-c",
            "core.hooksPath=",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Scanner Test",
            "-c",
            "user.email=scanner@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "git fixture command failed");
    String::from_utf8(result.stdout).unwrap().trim().into()
}

#[test]
fn history_includes_side_branches_and_reports_first_observed_commit() {
    let dir = tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    fs::write(dir.path().join("clean.txt"), "clean").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "initial"]);
    let main_branch = git(dir.path(), &["branch", "--show-current"]);
    git(dir.path(), &["checkout", "-qb", "side"]);
    fs::write(
        dir.path().join("side.txt"),
        secret("password", "syntheticBranchValue"),
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "introduce"]);
    let first = git(dir.path(), &["rev-parse", "HEAD"]);
    fs::write(
        dir.path().join("side.txt"),
        format!("# shifted\n{}", secret("password", "syntheticBranchValue")),
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "shift"]);
    git(dir.path(), &["checkout", "-q", &main_branch]);
    assert!(
        json(&run(dir.path(), &["--history", "--json"]))["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let report = json(&run(dir.path(), &["--history", "--all-refs", "--json"]));
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["first_seen_commit"], first);
    assert_eq!(report["history_scope"], "local-branches-and-tags");
}

#[test]
fn docker_and_workflow_rules_have_correct_scope() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("Dockerfile"),
        "FROM alpine:latest\nUSER root\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("not-a-dockerfile.txt"),
        "FROM alpine:latest\nUSER root\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    fs::write(
        dir.path().join(".github/workflows/build.yml"),
        format!(
            "steps:\n  - uses: actions/checkout@v4\n  - uses: actions/checkout@{}\n",
            "a".repeat(40)
        ),
    )
    .unwrap();
    let report = json(&run(dir.path(), &["--json"]));
    assert_eq!(report["findings"].as_array().unwrap().len(), 3);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["path"] != "not-a-dockerfile.txt")
    );
}

#[test]
fn html_report_escapes_untrusted_metadata_and_keeps_values_redacted() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("guvenlikbakici.toml"),"[[custom_rules]]\nid='custom-marker'\npattern='MARKER_[A-Z]{10}'\nmessage='Review <img src=x onerror=bad()>.'\nexplanation='Matched <script>bad()</script>.'\n").unwrap();
    let value = format!("MARKER_{}", "A".repeat(10));
    fs::write(dir.path().join("fixture.txt"), &value).unwrap();
    let result = run(dir.path(), &["--format", "html"]);
    assert_eq!(result.status.code(), Some(0));
    let html = String::from_utf8(result.stdout).unwrap();
    assert!(html.contains("lang=\"en\""));
    assert!(html.contains("&lt;script&gt;bad()&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=bad()&gt;"));
    assert!(!html.contains("<script>bad()"));
    assert!(!html.contains(&value));
    assert!(html.contains("Content-Security-Policy"));
}

#[test]
fn review_filters_saved_reports_and_marks_filtered_scope() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("first.txt"),
        secret("password", "syntheticReviewOne"),
    )
    .unwrap();
    fs::write(
        dir.path().join("second.txt"),
        secret("password", "syntheticReviewTwo"),
    )
    .unwrap();
    let path = dir.path().join("report.json");
    assert_eq!(
        run(dir.path(), &["--json", "--output", path.to_str().unwrap()])
            .status
            .code(),
        Some(0)
    );
    let result = Command::new(env!("CARGO_BIN_EXE_repora"))
        .args([
            "review",
            path.to_str().unwrap(),
            "--query",
            "second.txt",
            "--severity",
            "medium",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    let report = json(&result);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings_filtered"], true);
    assert!(
        !String::from_utf8(result.stdout)
            .unwrap()
            .contains("syntheticReviewTwo")
    );
    assert_eq!(
        run(dir.path(), &["--json", "--output", path.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn doctor_and_update_validate_local_state_without_network_or_installation() {
    let dir = tempdir().unwrap();
    let doctor = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("doctor")
        .arg(dir.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(doctor.status.code(), Some(0));
    assert!(json(&doctor).as_array().unwrap().iter().any(|check| {
        check["name"] == "configuration"
            && check["detail"]
                .as_str()
                .is_some_and(|d| d.contains("defaults"))
    }));
    assert!(
        json(&doctor)
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["name"] == "pre-commit-hook")
    );
    let missing = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("doctor")
        .arg(dir.path().join("missing"))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let update = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("update")
        .output()
        .unwrap();
    assert_eq!(update.status.code(), Some(0));
    let update = Command::new(env!("CARGO_BIN_EXE_repora"))
        .args(["update", "--source"])
        .arg(dir.path().join("missing"))
        .output()
        .unwrap();
    assert_eq!(update.status.code(), Some(2));
}

#[test]
fn baseline_distinguishes_new_assignment_inserted_before_existing_one() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("config.txt");
    let old = secret("password", "syntheticExistingOne");
    fs::write(&path, &old).unwrap();
    let baseline = dir.path().join("baseline.json");
    run(
        dir.path(),
        &["--save-baseline", baseline.to_str().unwrap(), "--json"],
    );
    fs::write(
        &path,
        format!("{}\n{old}", secret("api_key", "syntheticInsertedOne")),
    )
    .unwrap();
    let result = run(
        dir.path(),
        &[
            "--baseline",
            baseline.to_str().unwrap(),
            "--only-new",
            "--json",
        ],
    );
    assert_eq!(json(&result)["findings"][0]["line"], 1);
    assert_eq!(json(&result)["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn private_npm_registry_config_blocks_package_metadata_inventory() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".npmrc"),
        "registry=https://private.example/\n",
    )
    .unwrap();
    fs::write(dir.path().join("pnpm-lock.yaml"),"lockfileVersion: '9.0'\npackages:\n  internal-app@1.0.0:\n    resolution: {integrity: sha512-test}\n").unwrap();
    let result = run(dir.path(), &["--inventory", "--json"]);
    assert_eq!(result.status.code(), Some(2));
    assert_eq!(json(&result)["dependencies"].as_array().unwrap().len(), 0);
    assert_eq!(json(&result)["unsupported_dependencies"], 1);
    assert!(
        !String::from_utf8(result.stdout)
            .unwrap()
            .contains("internal-app")
    );
}

#[test]
fn vibe_coding_rules_and_entropy_filtering_work_without_leaking_values() {
    let dir = tempdir().unwrap();
    let openai = format!("sk-proj-{}", "aB3dE5fG7hJ9kL1m".repeat(2));
    let anthropic = format!("sk-ant-api03-{}", "Xy9Zw8Vu7Ts6Rq5P".repeat(2));
    let hf = format!("hf_{}", "AbCdEfGhIj123456".repeat(2));
    let groq = format!("gsk_{}", "MnOpQrStUv123456".repeat(3));
    let sg = format!(
        "SG.{}.{}",
        "AbCdEfGhIjKlMnOpQrStUv", "1234567890AbCdEfGhIjKlMnOpQrStUvWxYz1234567"
    );
    let tg = format!("123456789:AA{}", "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz");
    let resend = format!("re_{}", "AbCdEfGh12345678".repeat(2));
    let jwt = format!(
        "eyJ{}.eyJ{}.{}",
        "hbGciOiJIUzI1NiJ9",
        "c3ViIjoiMTIzNDU2Nzg5MCJ9",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    );
    let bearer_real = format!("Bearer {}", "xY9zK2mP4qR7sT1vW5aB8cD");
    let bearer_low_entropy = format!("Bearer {}", "a".repeat(24));
    let next_public = format!(
        "NEXT_PUBLIC_{}={}",
        "SERVICE_ROLE_KEY", "sUp3rR4nd0mClientLeak99"
    );
    let low_entropy_pass = secret("password", &"a".repeat(12));
    fs::write(
        dir.path().join(".env"),
        format!(
            "{openai}\n{anthropic}\n{hf}\n{groq}\n{sg}\n{tg}\n{resend}\n{jwt}\n{bearer_real}\n{bearer_low_entropy}\n{next_public}\n{low_entropy_pass}\n"
        ),
    )
    .unwrap();
    let result = run(dir.path(), &["--json", "--fail-on-findings"]);
    assert_eq!(result.status.code(), Some(1));
    let raw_out = String::from_utf8(result.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&raw_out).unwrap();
    let rules: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for expected in [
        "openai-api-key",
        "anthropic-api-key",
        "huggingface-token",
        "groq-api-key",
        "sendgrid-api-key",
        "telegram-bot-token",
        "resend-api-key",
        "jwt-token",
        "bearer-token",
        "client-exposed-secret",
    ] {
        assert!(rules.contains(&expected), "missing rule {expected}");
    }
    assert!(!rules.contains(&"hardcoded-secret"));
    assert_eq!(rules.iter().filter(|&&r| r == "bearer-token").count(), 1);
    for secret_val in [
        &openai,
        &anthropic,
        &hf,
        &groq,
        &sg,
        &tg,
        &resend,
        &jwt,
        "xY9zK2mP4qR7sT1vW5aB8cD",
        "sUp3rR4nd0mClientLeak99",
    ] {
        assert!(!raw_out.contains(secret_val), "leaked {secret_val}");
    }
}

#[test]
fn inline_repora_ignore_suppresses_with_audit_trail() {
    let dir = tempdir().unwrap();
    let first = secret("password", "syntheticInlineOne123");
    let second = secret("api_key", "syntheticInlineTwo456");
    let third = secret("secret_key", "syntheticActiveThree789");
    fs::write(
        dir.path().join("app.conf"),
        format!(
            "{first} # repora:ignore hardcoded-secret -- synthetic test value\n# repora:ignore\n{second}\n{third}\n"
        ),
    )
    .unwrap();
    let report = json(&run(dir.path(), &["--json"]));
    let findings = report["findings"].as_array().unwrap();
    let suppressed = report["suppressed"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["line"], 4);
    assert_eq!(suppressed.len(), 2);
    assert!(
        suppressed
            .iter()
            .any(|s| s["line"] == 1 && s["reason"] == "inline repora:ignore: synthetic test value")
    );
    assert!(
        suppressed
            .iter()
            .any(|s| s["line"] == 3 && s["reason"] == "inline repora:ignore")
    );
}

#[test]
fn init_generates_clean_config_hook_and_ci_without_overwriting() {
    let dir = tempdir().unwrap();
    let first = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("init")
        .arg(dir.path())
        .args(["--hook", "--ci"])
        .output()
        .unwrap();
    assert_eq!(first.status.code(), Some(0));
    assert!(dir.path().join("repora.toml").exists());
    assert!(dir.path().join(".githooks/pre-commit").exists());
    assert!(dir.path().join(".github/workflows/repora.yml").exists());

    // Self-scanning the initialized repo should pass with 0 findings.
    let scan = run(dir.path(), &["--json", "--fail-on-findings"]);
    assert_eq!(scan.status.code(), Some(0));
    assert_eq!(json(&scan)["findings"].as_array().unwrap().len(), 0);

    // Refuses to overwrite without --force.
    let second = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("init")
        .arg(dir.path())
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(2));
}

#[test]
fn parallel_working_tree_scan_is_deterministic_above_threshold() {
    let dir = tempdir().unwrap();
    for i in 0..16 {
        let content = if i % 4 == 0 {
            secret("password", &format!("syntheticParallel{i:02}Value"))
        } else {
            format!("clean file {i}")
        };
        fs::write(dir.path().join(format!("file_{i:02}.txt")), content).unwrap();
    }
    let first = json(&run(dir.path(), &["--json"]));
    let second = json(&run(dir.path(), &["--json"]));
    assert_eq!(first["scanned_files"], 16);
    assert_eq!(first["findings"], second["findings"]);
    assert_eq!(first["findings"].as_array().unwrap().len(), 4);
}

#[test]
fn history_diff_tree_scans_merge_commits_and_subsequent_edits() {
    let dir = tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    fs::write(dir.path().join("base.txt"), "clean base").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "base"]);
    let main_branch = git(dir.path(), &["branch", "--show-current"]);

    git(dir.path(), &["checkout", "-qb", "feature"]);
    fs::write(
        dir.path().join("feature.txt"),
        secret("password", "syntheticMergeBranchSecret"),
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "add secret on branch"]);

    git(dir.path(), &["checkout", "-q", &main_branch]);
    fs::write(dir.path().join("other.txt"), "clean main").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-qm", "main commit"]);
    git(
        dir.path(),
        &["merge", "--no-ff", "-qm", "merge feature", "feature"],
    );
    git(dir.path(), &["rm", "-q", "feature.txt"]);
    git(dir.path(), &["commit", "-qm", "cleanup secret"]);

    let report = json(&run(
        dir.path(),
        &["--history", "--json", "--fail-on-findings"],
    ));
    assert_eq!(report["complete"], true);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["path"], "feature.txt");
    assert_eq!(report["findings"][0]["source"], "history");
}

#[test]
fn rules_subcommand_lists_builtin_and_custom_rules_without_patterns() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("repora.toml"),
        "disabled_rules=['docker-latest-tag']\n[[custom_rules]]\nid='custom-demo-token'\npattern='DEMO_[0-9]{10}'\nmessage='Review demo token.'\nexplanation='Synthetic custom rule.'\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_repora"))
        .arg("rules")
        .arg(dir.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let raw = String::from_utf8(out.stdout).unwrap();
    assert!(!raw.contains("DEMO_[0-9]{10}"));
    let list: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let items = list.as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|r| r["id"] == "openai-api-key" && r["disabled"] == false)
    );
    assert!(
        items
            .iter()
            .any(|r| r["id"] == "docker-latest-tag" && r["disabled"] == true)
    );
    assert!(
        items
            .iter()
            .any(|r| r["id"] == "custom-demo-token" && r["custom"] == true)
    );
}

#[test]
fn webhook_stripe_aws_secret_and_sensitive_file_rules_detect_and_redact() {
    let dir = tempdir().unwrap();
    let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let stripe_wh = format!("whsec_{}", "AbCdEf123456".repeat(3));
    let slack_wh = format!(
        "https://hooks.slack.com/services/{}/{}/{}",
        "T00000001", "B00000002", "xYzAbCdEfGhIjKlMnOpQrStU"
    );
    let discord_wh = format!(
        "https://discord.com/api/webhooks/123456789012345678/{}",
        "aB3dE5fG7hJ9kL1mN2pQ".repeat(3) + "WxYz1234"
    );
    fs::write(
        dir.path().join(".env"),
        format!("AWS_SECRET_ACCESS_KEY={aws_secret}\n{stripe_wh}\n{slack_wh}\n{discord_wh}\n"),
    )
    .unwrap();
    fs::write(dir.path().join(".netrc"), "machine example.invalid").unwrap();
    let result = run(dir.path(), &["--json", "--fail-on-findings"]);
    assert_eq!(result.status.code(), Some(1));
    let raw = String::from_utf8(result.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let rules: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for expected in [
        "aws-secret-key",
        "stripe-webhook-secret",
        "slack-webhook",
        "discord-webhook",
        "sensitive-file",
        "environment-file",
    ] {
        assert!(rules.contains(&expected), "missing rule {expected}");
    }
    for val in [aws_secret, &stripe_wh, &slack_wh, &discord_wh] {
        assert!(!raw.contains(val), "leaked {val}");
    }
}

#[test]
fn utf8_bom_and_unquoted_code_expressions_are_handled_accurately() {
    let dir = tempdir().unwrap();
    // Leading UTF-8 BOM must not defeat line-1 rules or lockfile/requirements parsing.
    let next_public = format!(
        "\u{FEFF}NEXT_PUBLIC_{}={}\n",
        "SERVICE_ROLE_KEY", "sUp3rR4nd0mBomClientLeak"
    );
    fs::write(dir.path().join("prod.env"), next_public).unwrap();
    fs::write(
        dir.path().join("requirements.txt"),
        "\u{FEFF}flask==2.3.3\nrequests==2.31.0\n",
    )
    .unwrap();
    // Unquoted function calls and dotted member expressions must not false-positive.
    fs::write(
        dir.path().join("client.js"),
        "const headers = { 'x-apikey': apiKey.trim(), clientSecret: settings.clientSecret, access_token: env::TOKEN };\n",
    )
    .unwrap();
    let result = run(dir.path(), &["--inventory", "--json"]);
    assert_eq!(result.status.code(), Some(0));
    let report = json(&result);
    assert_eq!(report["complete"], true);
    assert_eq!(report["dependencies"].as_array().unwrap().len(), 2);
    let rules: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"client-exposed-secret"));
    assert!(rules.contains(&"environment-file"));
    assert!(!rules.contains(&"hardcoded-secret"));
}

#[test]
fn staged_batch_blob_reader_respects_file_size_limit() {
    let dir = tempdir().unwrap();
    git(dir.path(), &["init", "-q"]);
    let large = fs::File::create(dir.path().join("big.txt")).unwrap();
    large.set_len(4 * 1024 * 1024 + 1).unwrap();
    fs::write(
        dir.path().join("small.txt"),
        secret("password", "syntheticBatchBlobSecret"),
    )
    .unwrap();
    git(dir.path(), &["add", "."]);
    let result = run(dir.path(), &["--staged", "--json"]);
    assert_eq!(result.status.code(), Some(2));
    let report = json(&result);
    assert_eq!(report["complete"], false);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["skipped"][0]["reason"], "file-size-limit");
}
