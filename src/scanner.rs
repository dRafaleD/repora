use crate::{
    config::Config,
    git::{Blob, Git},
    model::{MAX_ENTRIES, MAX_FILE_BYTES, MAX_TOTAL_BYTES, Report},
    rules::{self, Location, Rule},
};
use std::{
    collections::{BTreeSet, HashSet},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use walkdir::{DirEntry, WalkDir};

pub struct Options<'a> {
    pub root: &'a Path,
    pub config: &'a Config,
    pub changed: Option<&'a str>,
    pub staged: bool,
    pub history: bool,
    pub max_commits: usize,
    pub dependencies: bool,
    pub inventory: bool,
    pub all_refs: bool,
    pub strict_coverage: bool,
    pub respect_gitignore: bool,
}

fn default_excluded(entry: &DirEntry) -> bool {
    entry.depth() > 0
        && entry.file_type().is_dir()
        && [
            ".git",
            ".repora",
            "node_modules",
            "target",
            "vendor",
            ".venv",
            "venv",
            "dist",
            "build",
        ]
        .iter()
        .any(|name| entry.file_name() == *name)
}

pub fn normalized(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text
    }
}

pub fn scan(options: &Options<'_>) -> Result<Report, &'static str> {
    let metadata =
        std::fs::symlink_metadata(options.root).map_err(|_| "Unable to read scan path")?;
    if metadata.file_type().is_symlink() {
        return Err("Scan root must not be a symbolic link");
    }
    let root = options
        .root
        .canonicalize()
        .map_err(|_| "Unable to resolve scan path")?;
    // Git emits conventional Windows paths; canonicalize both sides for prefix checks.
    let parent = if root.is_file() {
        root.parent().ok_or("Invalid file path")?
    } else {
        &root
    };
    let mut report = Report::new(if options.staged {
        "staged"
    } else if options.changed.is_some() {
        "changed"
    } else {
        "working-tree"
    });
    report
        .disabled_rules
        .clone_from(&options.config.disabled_rules);
    report
        .exclude_patterns
        .clone_from(&options.config.exclude_patterns);
    report
        .expired_exceptions
        .clone_from(&options.config.expired_exceptions);
    let strict_coverage = options.strict_coverage || options.config.strict_coverage;
    let respect_gitignore = options.respect_gitignore || options.config.respect_gitignore;
    report.scope_id = crate::fingerprint::hash(&[
        &normalized(&root),
        &report.mode,
        &format!(
            "history={}:{}:{};dependencies={};inventory={};strict={};gitignore={};ref={:?}",
            options.history,
            options.max_commits,
            options.all_refs,
            options.dependencies,
            options.inventory,
            strict_coverage,
            respect_gitignore,
            options.changed
        ),
        &options.config.policy_signature,
        env!("CARGO_PKG_VERSION"),
    ]);
    report.history_scope = if options.history {
        if options.all_refs {
            "local-branches-and-tags"
        } else {
            "HEAD-ancestors"
        }
    } else {
        "not-requested"
    }
    .into();
    let git = match Git::discover(parent) {
        Ok(mut git) => {
            if let Some(git) = &mut git {
                git.root = git
                    .root
                    .canonicalize()
                    .map_err(|_| "Unable to resolve Git root")?;
            }
            git
        }
        Err(err) => {
            report.error(err);
            None
        }
    };
    report.git = if git.is_some() {
        "repository"
    } else if report.errors > 0 {
        "unavailable"
    } else {
        "not-a-repository"
    }
    .into();
    if (options.staged || options.changed.is_some() || options.history) && git.is_none() {
        return Err("This scan mode requires a readable Git repository");
    }
    let mut rules = rules::rules();
    rules.extend(options.config.custom_rules.clone());
    let mut dependencies = crate::dependencies::Inventory::default();
    if options.staged {
        let git = git.as_ref().unwrap();
        match git.staged() {
            Ok(blobs) => scan_blobs(
                &blobs,
                git,
                &root,
                "staged",
                None,
                options.config,
                &rules,
                strict_coverage,
                &mut report,
                &mut dependencies,
            ),
            Err(err) => report.error(err),
        }
    } else {
        let changed = match (options.changed, &git) {
            (Some(reference), Some(git)) => Some(
                git.changed(reference)
                    .map_err(|_| "Unable to read comparison reference or Git diff")?,
            ),
            _ => None,
        };
        working_tree(
            &root,
            git.as_ref(),
            changed.as_ref(),
            options.config,
            &rules,
            strict_coverage,
            respect_gitignore,
            &mut report,
            &mut dependencies,
        );
    }
    if options.history && !report.at_limit() {
        let git = git.as_ref().unwrap();
        match git.commits(options.max_commits, options.all_refs) {
            Ok((commits, limited)) => {
                if limited {
                    report.limit("history-commit-limit");
                }
                let mut seen = HashSet::new();
                let mut entries = 0;
                for (index, commit) in commits.iter().enumerate() {
                    let result = if index == 0 {
                        git.tree(commit)
                    } else {
                        git.commit_changes(commit)
                    };
                    match result {
                        Ok(blobs) => {
                            entries += blobs.len();
                            if entries > MAX_ENTRIES {
                                report.limit("history-entry-limit");
                                break;
                            }
                            let blobs: Vec<_> = blobs
                                .into_iter()
                                .filter(|blob| seen.insert((blob.path.clone(), blob.oid.clone())))
                                .collect();
                            scan_blobs(
                                &blobs,
                                git,
                                &root,
                                "history",
                                Some(commit),
                                options.config,
                                &rules,
                                strict_coverage,
                                &mut report,
                                &mut crate::dependencies::Inventory::default(),
                            );
                            report.history_commits += 1;
                        }
                        Err(err) => {
                            report.error(err);
                            break;
                        }
                    }
                    if report.at_limit() {
                        break;
                    }
                }
            }
            Err(err) => report.error(err),
        }
    }
    if options.dependencies && !report.at_limit() {
        crate::dependencies::check(&dependencies, &mut report, options.config);
    } else if options.dependencies {
        report.dependency_status = "skipped-due-to-limits".into();
        report.limit("dependency-check-skipped");
    }
    if options.inventory && !options.dependencies {
        dependencies.publish(&mut report);
    }
    report.finish();
    Ok(report)
}

fn relative(root: &Path, path: &Path) -> Option<String> {
    if root.is_file() {
        if root == path {
            root.file_name().map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        }
    } else {
        path.strip_prefix(root).ok().map(normalized)
    }
}

struct WorkTarget {
    disk_path: PathBuf,
    rel_path: String,
    git_status: &'static str,
}

fn scan_work_target(
    target: &WorkTarget,
    config: &Config,
    rules: &[Rule],
    strict_coverage: bool,
    report: &mut Report,
    dependencies: &mut crate::dependencies::Inventory,
) {
    let location = Location {
        path: &target.rel_path,
        git_status: target.git_status,
        source: "working-tree",
        commit: None,
    };
    rules::scan_name(&location, report, config);
    if report.stop_if_limited() {
        return;
    }
    match read_file(&target.disk_path) {
        Ok(Some(bytes)) => analyze(
            &bytes,
            &location,
            config,
            rules,
            strict_coverage,
            report,
            dependencies,
        ),
        Ok(None) => report.skip(&target.rel_path, "working-tree", "file-size-limit"),
        Err(_) => {
            report.error("file-read-error");
            report.skip(&target.rel_path, "working-tree", "unreadable-file");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn working_tree(
    root: &Path,
    git: Option<&Git>,
    changed: Option<&BTreeSet<String>>,
    config: &Config,
    rules: &[Rule],
    strict_coverage: bool,
    respect_gitignore: bool,
    report: &mut Report,
    dependencies: &mut crate::dependencies::Inventory,
) {
    let mut excluded = 0;
    let mut excluded_files = 0;
    let mut targets = Vec::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .max_depth(64)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            let path = relative(root, entry.path()).unwrap_or_default();
            if default_excluded(entry) || (entry.depth() > 0 && config.excluded(&path)) {
                if entry.file_type().is_dir() {
                    excluded += 1;
                } else {
                    excluded_files += 1;
                }
                false
            } else {
                true
            }
        });
    for (index, entry) in walker.enumerate() {
        if index >= MAX_ENTRIES {
            report.limit("entry-limit");
            break;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                report.error("directory-read-error");
                continue;
            }
        };
        if entry.file_type().is_dir() {
            if entry.depth() == 64 {
                report.limit("depth-limit");
            }
            continue;
        }
        let path = relative(root, entry.path()).unwrap_or_default();
        if config.excluded(&path) {
            report.excluded_files += 1;
            continue;
        }
        if let (Some(changed), Some(git)) = (changed, git) {
            let git_path = entry
                .path()
                .strip_prefix(&git.root)
                .map(normalized)
                .unwrap_or_default();
            if !changed.contains(&git_path) {
                continue;
            }
        }
        if !entry.file_type().is_file() {
            report.skip(&path, "working-tree", "symlink-or-special-file");
            continue;
        }
        let status = git.map(|git| git.status(entry.path())).unwrap_or("unknown");
        if respect_gitignore && status == "ignored" {
            report.excluded_files += 1;
            continue;
        }
        targets.push(WorkTarget {
            disk_path: entry.into_path(),
            rel_path: path,
            git_status: status,
        });
    }
    report.excluded_directories += excluded;
    report.excluded_files += excluded_files;

    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8)
        .min(targets.len());
    if workers <= 1 || targets.len() <= 8 {
        for target in &targets {
            scan_work_target(target, config, rules, strict_coverage, report, dependencies);
            if report.stop_if_limited() {
                break;
            }
        }
        return;
    }

    let next = AtomicUsize::new(0);
    let total_bytes = AtomicU64::new(report.bytes_read);
    let stopped = AtomicBool::new(false);
    let batches: Vec<Vec<(usize, Report, crate::dependencies::Inventory)>> =
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        if stopped.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(target) = targets.get(idx) else {
                            break;
                        };
                        let mut file_report = Report::new(&report.mode);
                        let mut file_deps = crate::dependencies::Inventory::default();
                        scan_work_target(
                            target,
                            config,
                            rules,
                            strict_coverage,
                            &mut file_report,
                            &mut file_deps,
                        );
                        let seen_bytes = total_bytes
                            .fetch_add(file_report.bytes_read, Ordering::Relaxed)
                            + file_report.bytes_read;
                        if seen_bytes >= MAX_TOTAL_BYTES {
                            stopped.store(true, Ordering::Relaxed);
                        }
                        local.push((idx, file_report, file_deps));
                    }
                    local
                }));
            }
            handles.into_iter().flat_map(|h| h.join().ok()).collect()
        });

    let mut ordered: Vec<(usize, Report, crate::dependencies::Inventory)> =
        batches.into_iter().flatten().collect();
    ordered.sort_by_key(|(idx, _, _)| *idx);
    let total_targets = targets.len();
    for (pos, (_, file_report, file_deps)) in ordered.into_iter().enumerate() {
        dependencies.merge(file_deps);
        if !report.merge_partial(file_report) {
            break;
        }
        if pos + 1 < total_targets && report.stop_if_limited() {
            break;
        }
    }
}

fn read_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_FILE_BYTES {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(if bytes.len() as u64 > MAX_FILE_BYTES {
        None
    } else {
        Some(bytes)
    })
}

#[allow(clippy::too_many_arguments)]
fn scan_blobs(
    blobs: &[Blob],
    git: &Git,
    root: &Path,
    source: &str,
    commit: Option<&str>,
    config: &Config,
    rules: &[Rule],
    strict_coverage: bool,
    report: &mut Report,
    dependencies: &mut crate::dependencies::Inventory,
) {
    let mut eligible: Vec<(String, &Blob)> = Vec::new();
    for blob in blobs {
        let absolute: PathBuf = git.root.join(&blob.path);
        let Some(path) = relative(root, &absolute) else {
            continue;
        };
        if config.excluded(&path)
            || path.split('/').any(|part| {
                [
                    ".git",
                    ".repora",
                    "node_modules",
                    "target",
                    "vendor",
                    ".venv",
                    "venv",
                    "dist",
                    "build",
                ]
                .contains(&part)
            })
        {
            continue;
        }
        eligible.push((path, blob));
    }
    let fetch_oids: Vec<&str> = eligible
        .iter()
        .filter(|(_, blob)| ["100644", "100755"].contains(&blob.mode.as_str()))
        .map(|(_, blob)| blob.oid.as_str())
        .collect();
    let contents = match git.read_blobs(&fetch_oids) {
        Ok(map) => Some(map),
        Err(err) => {
            report.error(err);
            None
        }
    };
    for (path, blob) in eligible {
        let location = Location {
            path: &path,
            git_status: if source == "history" {
                "committed"
            } else {
                "tracked"
            },
            source,
            commit,
        };
        rules::scan_name(&location, report, config);
        if report.stop_if_limited() {
            break;
        }
        if !["100644", "100755"].contains(&blob.mode.as_str()) {
            report.skip(&path, source, "symlink-or-submodule");
            continue;
        }
        let Some(map) = &contents else {
            report.skip(&path, source, "git-blob-read-error");
            continue;
        };
        match map.get(&blob.oid) {
            Some(Some(bytes)) => analyze(
                bytes,
                &location,
                config,
                rules,
                strict_coverage,
                report,
                dependencies,
            ),
            Some(None) => report.skip(&path, source, "file-size-limit"),
            None => {
                report.error("git-blob-read-error");
                report.skip(&path, source, "git-blob-read-error");
            }
        }
        if report.stop_if_limited() {
            break;
        }
    }
}

fn analyze(
    bytes: &[u8],
    location: &Location<'_>,
    config: &Config,
    rules: &[Rule],
    strict_coverage: bool,
    report: &mut Report,
    dependencies: &mut crate::dependencies::Inventory,
) {
    report.bytes_read += bytes.len() as u64;
    if report.bytes_read > MAX_TOTAL_BYTES {
        report.limit("total-byte-limit");
        return;
    }
    let content = match std::str::from_utf8(bytes) {
        Ok(content) if !content.contains('\0') => {
            content.strip_prefix('\u{FEFF}').unwrap_or(content)
        }
        _ => {
            report.skip_binary(location.path, location.source, strict_coverage);
            return;
        }
    };
    report.scanned_files += 1;
    rules::scan_content(content, location, rules, report, config);
    dependencies.collect(location, content);
}
