use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub struct Git {
    pub root: PathBuf,
    tracked: BTreeSet<String>,
    ignored: BTreeSet<String>,
}

// Pipes are drained concurrently, but never retain more than the requested bound.
pub fn run(root: &Path, args: &[&str], max: usize) -> Result<Vec<u8>, &'static str> {
    run_with_stdin(root, args, None, max)
}

fn run_with_stdin(
    root: &Path,
    args: &[&str],
    input: Option<&[u8]>,
    max: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut command = Command::new("git");
    command
        .current_dir(root)
        .args([
            "--no-pager",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=",
            "-c",
            "diff.external=",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| "git-unavailable")?;
    let writer = input.map(|data| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let payload = data.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        })
    });
    let stdout = child.stdout.take().ok_or("git-output-error")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout.take(max as u64 + 1).read_to_end(&mut bytes);
        (result, bytes)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() < Duration::from_secs(20) => {
                let step = if start.elapsed() < Duration::from_millis(25) {
                    Duration::from_millis(1)
                } else {
                    Duration::from_millis(5)
                };
                thread::sleep(step);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break Err("git-timeout-or-error");
            }
        }
    };
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    let (read, bytes) = reader.join().map_err(|_| "git-output-error")?;
    read.map_err(|_| "git-output-error")?;
    if bytes.len() > max {
        return Err("git-output-limit");
    }
    if !status?.success() {
        return Err("git-command-failed");
    }
    Ok(bytes)
}

fn names(bytes: Vec<u8>) -> Result<BTreeSet<String>, &'static str> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            std::str::from_utf8(s)
                .map(str::to_owned)
                .map_err(|_| "git-non-utf8-path")
        })
        .collect()
}

impl Git {
    pub fn discover(root: &Path) -> Result<Option<Self>, &'static str> {
        let output = match run(root, &["rev-parse", "--show-toplevel"], 32 * 1024) {
            Ok(output) => output,
            Err("git-command-failed") => return Ok(None),
            Err(err) => return Err(err),
        };
        let text = std::str::from_utf8(&output).map_err(|_| "git-non-utf8-path")?;
        let root = PathBuf::from(
            text.strip_suffix('\n')
                .unwrap_or(text)
                .trim_end_matches('\r'),
        );
        let tracked = names(run(
            &root,
            &["ls-files", "--cached", "-z"],
            16 * 1024 * 1024,
        )?)?;
        let ignored = names(run(
            &root,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            ],
            16 * 1024 * 1024,
        )?)?;
        Ok(Some(Self {
            root,
            tracked,
            ignored,
        }))
    }
    pub fn status(&self, absolute: &Path) -> &'static str {
        let path = absolute
            .strip_prefix(&self.root)
            .map(crate::scanner::normalized)
            .unwrap_or_default();
        if self.tracked.contains(&path) {
            "tracked"
        } else if self.ignored.contains(&path) {
            "ignored"
        } else {
            "untracked"
        }
    }
    pub fn resolve(&self, reference: &str) -> Result<String, &'static str> {
        let revision = format!("{reference}^{{commit}}");
        let output = run(
            &self.root,
            &["rev-parse", "--verify", "--end-of-options", &revision],
            256,
        )?;
        let oid = String::from_utf8(output)
            .map_err(|_| "git-invalid-oid")?
            .trim()
            .to_owned();
        if !valid_oid(&oid) {
            return Err("git-invalid-oid");
        }
        Ok(oid)
    }
    pub fn changed(&self, reference: &str) -> Result<BTreeSet<String>, &'static str> {
        let oid = self.resolve(reference)?;
        let mut changed = names(run(
            &self.root,
            &[
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--name-only",
                "--diff-filter=ACMRT",
                "-z",
                &oid,
                "--",
            ],
            16 * 1024 * 1024,
        )?)?;
        changed.extend(names(run(
            &self.root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
            16 * 1024 * 1024,
        )?)?);
        Ok(changed)
    }
    pub fn staged(&self) -> Result<Vec<Blob>, &'static str> {
        let changed = names(run(
            &self.root,
            &[
                "diff",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--name-only",
                "--diff-filter=ACMRT",
                "-z",
                "--",
            ],
            16 * 1024 * 1024,
        )?)?;
        let records = run(&self.root, &["ls-files", "--stage", "-z"], 16 * 1024 * 1024)?;
        let mut blobs = BTreeMap::new();
        for record in records.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let text = std::str::from_utf8(record).map_err(|_| "git-non-utf8-path")?;
            let (meta, path) = text.split_once('\t').ok_or("git-invalid-index")?;
            let parts: Vec<_> = meta.split_whitespace().collect();
            if parts.len() != 3 || parts[2] != "0" {
                return Err("git-unmerged-index");
            }
            if changed.contains(path) {
                blobs.insert(path.to_owned(), Blob::new(parts[0], parts[1], path)?);
            }
        }
        Ok(blobs.into_values().collect())
    }
    pub fn commits(&self, max: usize, all_refs: bool) -> Result<(Vec<String>, bool), &'static str> {
        let count = format!("--max-count={}", max + 1);
        let mut args = vec!["rev-list", "--topo-order", &count];
        if all_refs {
            args.extend(["--branches", "--tags"]);
        }
        args.extend(["HEAD", "--"]);
        let bytes = run(&self.root, &args, (max + 1) * 70)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "git-invalid-oid")?;
        let mut commits: Vec<_> = text.lines().map(str::to_owned).collect();
        if commits.iter().any(|oid| !valid_oid(oid)) {
            return Err("git-invalid-oid");
        }
        let limited = commits.len() > max;
        commits.truncate(max);
        commits.reverse();
        Ok((commits, limited))
    }
    pub fn tree(&self, commit: &str) -> Result<Vec<Blob>, &'static str> {
        let bytes = run(
            &self.root,
            &["ls-tree", "-r", "-z", "--full-tree", commit],
            16 * 1024 * 1024,
        )?;
        let mut blobs = Vec::new();
        for record in bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let text = std::str::from_utf8(record).map_err(|_| "git-non-utf8-path")?;
            let (meta, path) = text.split_once('\t').ok_or("git-invalid-tree")?;
            let parts: Vec<_> = meta.split_whitespace().collect();
            if parts.len() != 3 {
                return Err("git-invalid-tree");
            }
            blobs.push(Blob::new(parts[0], parts[2], path)?);
        }
        Ok(blobs)
    }
    pub fn commit_changes(&self, commit: &str) -> Result<Vec<Blob>, &'static str> {
        let bytes = run(
            &self.root,
            &[
                "diff-tree",
                "--root",
                "--no-commit-id",
                "-r",
                "-m",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--diff-filter=AMC",
                "-z",
                commit,
            ],
            16 * 1024 * 1024,
        )?;
        let mut tokens = bytes.split(|&b| b == 0).filter(|s| !s.is_empty());
        let mut blobs = Vec::new();
        while let Some(meta_bytes) = tokens.next() {
            let path_bytes = tokens.next().ok_or("git-invalid-diff-tree")?;
            let meta = std::str::from_utf8(meta_bytes).map_err(|_| "git-invalid-diff-tree")?;
            let path = std::str::from_utf8(path_bytes).map_err(|_| "git-non-utf8-path")?;
            let parts: Vec<_> = meta.split_whitespace().collect();
            if parts.len() != 5 || !parts[0].starts_with(':') {
                return Err("git-invalid-diff-tree");
            }
            blobs.push(Blob::new(parts[1], parts[3], path)?);
        }
        Ok(blobs)
    }
    pub fn read_blobs(
        &self,
        oids: &[&str],
    ) -> Result<HashMap<String, Option<Vec<u8>>>, &'static str> {
        const CHUNK_BUDGET: usize = 24 * 1024 * 1024;
        let unique: BTreeSet<&str> = oids.iter().copied().collect();
        let mut out = HashMap::with_capacity(unique.len());
        if unique.is_empty() {
            return Ok(out);
        }
        let mut check_input = String::with_capacity(unique.len() * 42);
        for oid in &unique {
            if !valid_oid(oid) {
                return Err("git-invalid-oid");
            }
            check_input.push_str(oid);
            check_input.push('\n');
        }
        let check_bytes = run_with_stdin(
            &self.root,
            &["cat-file", "--batch-check"],
            Some(check_input.as_bytes()),
            unique.len() * 128 + 1024,
        )?;
        let check_text = std::str::from_utf8(&check_bytes).map_err(|_| "git-invalid-size")?;
        let mut to_fetch: Vec<(String, usize)> = Vec::new();
        for line in check_text.lines() {
            let parts: Vec<_> = line.split_whitespace().collect();
            if parts.len() != 3 || parts[1] != "blob" {
                return Err("git-invalid-size");
            }
            let size: u64 = parts[2].parse().map_err(|_| "git-invalid-size")?;
            if size > crate::model::MAX_FILE_BYTES {
                out.insert(parts[0].to_owned(), None);
            } else {
                let len = usize::try_from(size).map_err(|_| "git-invalid-size")?;
                to_fetch.push((parts[0].to_owned(), len));
            }
        }
        let mut start = 0;
        while start < to_fetch.len() {
            let mut batch_input = String::new();
            let mut expected_max = 0usize;
            let mut end = start;
            while end < to_fetch.len() {
                let (oid, size) = &to_fetch[end];
                let entry_cost = size + 128;
                if end > start && expected_max + entry_cost > CHUNK_BUDGET {
                    break;
                }
                batch_input.push_str(oid);
                batch_input.push('\n');
                expected_max += entry_cost;
                end += 1;
            }
            let bytes = run_with_stdin(
                &self.root,
                &["cat-file", "--batch"],
                Some(batch_input.as_bytes()),
                expected_max + 4096,
            )?;
            let mut pos = 0;
            while pos < bytes.len() {
                let nl = bytes[pos..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .ok_or("git-blob-read-error")?;
                let header = std::str::from_utf8(&bytes[pos..pos + nl])
                    .map_err(|_| "git-blob-read-error")?
                    .trim_end_matches('\r');
                pos += nl + 1;
                let parts: Vec<_> = header.split_whitespace().collect();
                if parts.len() != 3 || parts[1] != "blob" {
                    return Err("git-blob-read-error");
                }
                let size: usize = parts[2].parse().map_err(|_| "git-blob-read-error")?;
                if pos + size > bytes.len() {
                    return Err("git-blob-read-error");
                }
                out.insert(parts[0].to_owned(), Some(bytes[pos..pos + size].to_vec()));
                pos += size;
                if bytes.get(pos) == Some(&b'\n') {
                    pos += 1;
                }
            }
            start = end;
        }
        Ok(out)
    }
}

pub struct Blob {
    pub mode: String,
    pub oid: String,
    pub path: String,
}
impl Blob {
    fn new(mode: &str, oid: &str, path: &str) -> Result<Self, &'static str> {
        if !valid_oid(oid) || Path::new(path).is_absolute() || path.split('/').any(|p| p == "..") {
            return Err("git-invalid-path-or-oid");
        }
        Ok(Self {
            mode: mode.into(),
            oid: oid.into(),
            path: path.into(),
        })
    }
}
fn valid_oid(oid: &str) -> bool {
    [40, 64].contains(&oid.len()) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}
