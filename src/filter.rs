//! The project filter: a FUSE passthrough between libkrun and a project
//! share that applies hide and read-only rules on the host.
//!
//! libkrun's virtio-fs server shares the filter's mount instead of the
//! project directory, so every lookup, create, rename and link the guest
//! makes reaches the filter by name, and the filter checks the path against
//! the rules right then. That covers paths that don't exist yet: creating
//! `.mcp.json` fails just like writing to an existing one. The guest kernel
//! resolves symlinks itself, one lookup per component, and
//! `fuse-backend-rs`'s passthrough opens each component relative to its
//! parent with `O_NOFOLLOW`, so a symlink never takes a path around a rule.
//!
//! [`serve`] runs in a process of its own, so the session process that later
//! forks the VM child never has filter threads in it.

use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use fuse_backend_rs::abi::fuse_abi::{CreateIn, stat64, statvfs64};
use fuse_backend_rs::api::filesystem::{
    Context, DirEntry, Entry, FileLock, FileSystem, FsOptions, GetxattrReply, IoctlData,
    ListxattrReply, OpenOptions, ROOT_ID, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use fuse_backend_rs::api::server::Server;
use fuse_backend_rs::passthrough::{CachePolicy, Config, PassthroughFs};
use fuse_backend_rs::transport::FuseSession;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditLog, audit};
use crate::git::GitPaths;

/// Paths the host runs or reads as configuration without asking.
///
/// A hijacked agent could plant code there that runs as you, so they're
/// read-only in every session, together with every git directory (see
/// [`read_only_patterns`]). Each pattern matches at any depth, since the
/// directory you work in can be anywhere below the mount.
pub const BUILTIN_READ_ONLY: &[&str] = &[
    // Git takes a directory with a `HEAD` as a repository and runs the programs
    // its config names. If the guest can't make a `HEAD`, it can't make one.
    "HEAD",
    ".envrc*",
    ".devcontainer.json",
    "**/.vscode/tasks.json",
    "**/.vscode/settings.json",
    "**/.vscode/mcp.json",
    "**/.cursor/",
    "**/.gemini/settings.json",
    "**/.zed/",
    "*.code-workspace",
    "**/.devcontainer/",
    "**/.claude/settings*.json",
    "**/.claude/hooks/",
    ".mcp.json",
    ".codex/",
    ".opencode/",
    ".pi/",
    "redan.toml",
    ".pre-commit-config.yaml",
    ".husky/",
    "lefthook*.yml",
    "lefthook*.yaml",
    "lefthook*.json",
    "lefthook*.toml",
    ".lefthook*.yml",
    ".lefthook*.yaml",
    ".lefthook/",
    "mise.toml",
    "mise.*.toml",
    ".mise.toml",
    ".mise.*.toml",
    "**/.mise/",
    "**/mise/config*.toml",
    "**/mise/conf.d/",
    "**/.config/mise/",
    "**/.config/mise.toml",
];

/// What git writes in its directory in daily use. Everything else there decides
/// what git runs on the host: `config`, `hooks`, `commondir`, `info` and
/// `worktrees`, and also the todo lists of a rebase or a cherry-pick, whose
/// `exec` lines run on `--continue`, so those only work on the host. Submodules'
/// git directories under `modules` are read-only as a whole, since a pattern
/// can't tell where one of them ends.
const GIT_WRITES: &[&str] = &[
    "objects",
    "refs",
    "logs",
    "index",
    "index.*",
    "next-index-*",
    "HEAD",
    "ORIG_HEAD",
    "FETCH_HEAD",
    "MERGE_HEAD",
    "MERGE_MSG",
    "MERGE_MODE",
    "MERGE_RR",
    "AUTO_MERGE",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_*",
    "COMMIT_EDITMSG",
    "SQUASH_MSG",
    "TAG_EDITMSG",
    "packed-refs",
    "packed-refs.new",
    "shallow",
    "rr-cache",
    "lfs",
    "gc.pid",
    "gc.log",
];

/// The read-only patterns for a mount whose rules start at `base`: the built-in
/// ones, `files` from `[files]`, and what `git` says about the repositories.
///
/// The last pattern that matches a path counts, see [`Rules`]. So git can write
/// its own files even if you have a rule like `*.lock`, and nothing makes git's
/// config and hooks writable.
#[must_use]
pub fn read_only_patterns(files: &[String], git: &GitPaths, base: &Path) -> Vec<String> {
    let mut patterns: Vec<String> = BUILTIN_READ_ONLY.iter().map(ToString::to_string).collect();
    for pattern in files {
        // `launch` refuses these, since they'd make a built-in path writable.
        if !pattern.starts_with('!') {
            patterns.push(pattern.clone());
        }
    }

    patterns.push("**/.git".to_string());
    let mut git_dirs = vec![PathBuf::from("**/.git")];
    for git_dir in &git.git_dirs {
        if let Ok(inside) = git_dir.strip_prefix(base) {
            git_dirs.push(Path::new("/").join(escape_path(inside)));
        }
    }
    for git_dir in &git_dirs {
        for name in GIT_WRITES {
            let file = git_dir.join(name);
            patterns.push(format!("!{}", file.display()));
            // Git writes a file as `<name>.lock` first and then renames it.
            patterns.push(format!("!{}.lock", file.display()));
        }
    }
    for git_dir in &git_dirs {
        // It names another repository, and `git fetch` runs git in there.
        let alternates = git_dir.join("objects/info/alternates");
        patterns.push(alternates.display().to_string());
    }
    patterns.extend(patterns_for_paths(&git.protected, base));
    patterns
}

/// Hide and read-only rules, as gitignore-style patterns relative to the
/// base directory, see [`base_and_root`].
///
/// A pattern without a `/`, or with one only at the end, matches at any
/// depth. Any other pattern is anchored at the base, and a leading `/` only
/// makes that explicit. `*` doesn't cross a `/`, `**` does, and a pattern also
/// covers everything below what it matches. A read-only pattern starting
/// with `!` makes what it matches writable again, unless a later pattern
/// matches it too.
pub struct Rules {
    hide: GlobSet,
    /// The globs of all read-only patterns, in the same order.
    read_only: GlobSet,
    /// For each glob in `read_only`, whether its pattern starts with `!`.
    exceptions: Vec<bool>,
    /// The directories above each anchored hide or read-only pattern.
    /// Renaming or removing one would move what's below it out of the
    /// rule's reach, and let the guest put its own in place.
    parents: GlobSet,
}

/// The glob a pattern turns into, with the leading `/` and trailing `/`
/// gone and `**/` added in front of an unanchored one.
fn base_glob(pattern: &str) -> String {
    let trimmed = pattern.trim_end_matches('/');
    match trimmed.strip_prefix('/') {
        Some(anchored) => anchored.to_string(),
        None if trimmed.contains('/') => trimmed.to_string(),
        None => format!("**/{trimmed}"),
    }
}

/// The base directory that the rules' paths start at in a mount of `source`, and
/// the mount's own path below it.
///
/// A mount inside the project goes by the project's paths, so a rule for
/// `docs/api` works in a mount of `docs` too. Any other mount goes by its own
/// name, so `.vscode/tasks.json` is protected in a mount of `../.vscode`.
/// Both paths have to be without links.
#[must_use]
pub fn base_and_root<'a>(source: &'a Path, project: &'a Path) -> (&'a Path, &'a Path) {
    if let Ok(root) = source.strip_prefix(project) {
        return (project, root);
    }
    match (source.parent(), source.file_name()) {
        (Some(parent), Some(name)) => (parent, Path::new(name)),
        // Only `/` has neither.
        _ => (source, Path::new("")),
    }
}

/// The `[files]` patterns for a mount of `source`, relative to its base, see
/// [`base_and_root`]. A pattern with a `/`, like `/secrets`, starts at the
/// project and at the top of the mount.
#[must_use]
pub fn patterns_for_mount(patterns: &[String], source: &Path, project: &Path) -> Vec<String> {
    let (base, root) = base_and_root(source, project);
    let mut all = reanchor(patterns, root);
    if let Ok(below) = project.strip_prefix(base) {
        for pattern in reanchor(patterns, below) {
            if !all.contains(&pattern) {
                all.push(pattern);
            }
        }
    }
    all
}

/// Rewrite `patterns` that start at `dir` for the directory that `dir` is
/// relative to. An empty `dir` changes nothing.
#[must_use]
pub fn reanchor(patterns: &[String], dir: &Path) -> Vec<String> {
    if dir == Path::new("") {
        return patterns.to_vec();
    }
    patterns
        .iter()
        .map(|pattern| reanchor_pattern(pattern, dir))
        .collect()
}

/// `/secrets` for the directory `web` is `/web/secrets` from further up. A
/// pattern that matches at any depth, like `.env`, stays the same.
fn reanchor_pattern(pattern: &str, dir: &Path) -> String {
    let glob = base_glob(pattern);
    if glob.starts_with("**/") {
        return pattern.to_string();
    }
    format!("/{}/{glob}", escape_path(dir))
}

/// The patterns for absolute `paths` in a mount whose rules start at `base`.
/// Leaves out what's outside it.
///
/// None of the paths may go through a link. One like `web/..` matches nothing,
/// but it keeps `web` from being replaced.
#[must_use]
pub fn patterns_for_paths(paths: &[PathBuf], base: &Path) -> Vec<String> {
    let mut patterns = Vec::new();
    for path in paths {
        let pattern = if base.starts_with(path) {
            // Everything in the mount is below this path.
            "*".to_string()
        } else if let Ok(inside) = path.strip_prefix(base) {
            format!("/{}", escape_path(inside))
        } else {
            continue;
        };
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
    }
    patterns
}

/// `path` for use in a pattern. A directory can have a name like `[slug]`,
/// which would match other names than its own.
#[must_use]
pub fn escape_path(path: &Path) -> String {
    // A backslash is an escape in a pattern, and `globset::escape` leaves it
    // alone.
    let path = path.to_string_lossy().replace('\\', r"\\");
    globset::escape(&path)
}

/// A set of `(pattern, glob)` pairs. Errors name the pattern as you wrote it.
fn glob_set(globs: &[(&str, String)]) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for (pattern, glob) in globs {
        builder.add(
            GlobBuilder::new(glob)
                .literal_separator(true)
                .build()
                .map_err(|e| format!("invalid pattern {pattern:?}: {}", e.kind()))?,
        );
    }
    builder.build().map_err(|e| e.to_string())
}

/// A pattern's globs: the match itself and everything below it.
fn with_children(pattern: &str) -> [(&str, String); 2] {
    let base = base_glob(pattern);
    [(pattern, format!("{base}/**")), (pattern, base)]
}

/// The globs for the directories above what a pattern matches. A leading
/// `**` is left out, since it matches every directory.
fn parents_of(pattern: &str) -> Vec<(&str, String)> {
    let base = base_glob(pattern);
    let parts: Vec<&str> = base.split('/').collect();
    let mut parents = Vec::new();
    for n in 1..parts.len() {
        let parent = parts[..n].join("/");
        if parent != "**" {
            parents.push((pattern, parent));
        }
    }
    parents
}

impl Rules {
    /// Rules for `hide` and `read_only` patterns.
    ///
    /// # Errors
    ///
    /// Returns a message naming the pattern if one isn't a valid glob.
    pub fn new(hide: &[String], read_only: &[String]) -> Result<Self, String> {
        let mut hide_globs = Vec::new();
        let mut read_only_globs = Vec::new();
        let mut exceptions = Vec::new();
        let mut parent_globs = Vec::new();
        for pattern in hide {
            hide_globs.extend(with_children(pattern));
            parent_globs.extend(parents_of(pattern));
        }
        for pattern in read_only {
            let exception = pattern.strip_prefix('!');
            for glob in with_children(exception.unwrap_or(pattern)) {
                read_only_globs.push(glob);
                exceptions.push(exception.is_some());
            }
            if exception.is_none() {
                parent_globs.extend(parents_of(pattern));
            }
        }
        Ok(Self {
            hide: glob_set(&hide_globs)?,
            read_only: glob_set(&read_only_globs)?,
            exceptions,
            parents: glob_set(&parent_globs)?,
        })
    }

    /// Whether `path`, relative to the base, is hidden.
    #[must_use]
    pub fn hidden(&self, path: &str) -> bool {
        self.hide.is_match(path)
    }

    /// Whether `path`, relative to the base, is read-only.
    #[must_use]
    pub fn read_only(&self, path: &str) -> bool {
        self.last_match_is_exception(path) == Some(false)
    }

    /// Whether `path` is a file that git writes in its own directory, which is
    /// all that `!` patterns are for.
    fn git_writes(&self, path: &str) -> bool {
        self.last_match_is_exception(path) == Some(true)
    }

    /// Whether the last read-only pattern that matches `path` starts with `!`.
    /// `None` if none matches.
    fn last_match_is_exception(&self, path: &str) -> Option<bool> {
        // The matches come in the order of the globs.
        let last = *self.read_only.matches(path).last()?;
        self.exceptions.get(last).copied()
    }

    /// Whether `path` mustn't be created, removed or renamed: it's
    /// read-only, or it's a directory above something a rule covers.
    #[must_use]
    pub fn fixed(&self, path: &str) -> bool {
        self.read_only(path) || self.parents.is_match(path)
    }
}

/// What the filter process needs, sent to it as JSON on stdin.
#[derive(Debug, Serialize, Deserialize)]
pub struct FilterConfig {
    /// The mounted directory on the host.
    pub source: PathBuf,
    /// Where `source` is below the directory that `hide` and `read_only` are
    /// relative to, see [`base_and_root`]. Empty if it's that directory.
    pub root: String,
    /// Where the filtered view is mounted, for libkrun to share.
    pub mountpoint: PathBuf,
    pub hide: Vec<String>,
    pub read_only: Vec<String>,
    /// The session's audit log, for `fs_deny` events.
    pub audit_log: Option<PathBuf>,
}

/// Threads serving FUSE requests. libkrun sends several at once.
const THREADS: usize = 4;

/// Mount the filtered view of `config.source` at `config.mountpoint` and
/// serve it until the mount goes away. Calls `ready` once the mount is up.
///
/// The mount goes through `fusermount3` with `auto_unmount`, so it goes away
/// when this process exits, and without `allow_other`, so only you can use
/// it.
///
/// # Errors
///
/// Returns a message if the rules are invalid, the audit log can't be
/// opened, or the source can't be served or mounted.
pub fn serve(config: &FilterConfig, ready: impl FnOnce()) -> Result<(), String> {
    let rules = Rules::new(&config.hide, &config.read_only)?;
    let audit_log = match &config.audit_log {
        Some(path) => Some(
            crate::audit::open(path)
                .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let passthrough: PassthroughFs = PassthroughFs::new(Config {
        root_dir: config.source.to_string_lossy().into_owned(),
        xattr: true,
        do_import: true,
        cache_policy: CachePolicy::Auto,
        ..Default::default()
    })
    .map_err(|e| format!("cannot serve {}: {e}", config.source.display()))?;
    passthrough
        .import()
        .map_err(|e| format!("cannot serve {}: {e}", config.source.display()))?;
    let server = Arc::new(Server::new(Filter::new(
        passthrough,
        rules,
        config.root.clone(),
        audit_log,
    )));

    let mut session =
        FuseSession::new_with_autounmount(&config.mountpoint, "redan", "", false, true)
            .map_err(|e| e.to_string())?;
    session.set_allow_other(false);
    session.mount().map_err(|e| {
        format!(
            "cannot mount the project filter on {} (is fusermount3 installed?): {e}",
            config.mountpoint.display()
        )
    })?;
    let mut workers = Vec::new();
    for _ in 0..THREADS {
        let server = Arc::clone(&server);
        let mut channel = session.new_channel().map_err(|e| e.to_string())?;
        workers.push(std::thread::spawn(move || {
            while let Ok(Some((reader, writer))) = channel.get_request() {
                if let Err(e) = server.handle_message(reader, writer.into(), None, None) {
                    log::debug!("project filter request failed: {e}");
                }
            }
        }));
    }
    ready();
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

/// A path the kernel knows an inode by, as the rules see it, and how many
/// lookups it holds on it.
struct Known {
    path: String,
    lookups: u64,
}

/// Applies [`Rules`] in front of another FUSE filesystem.
pub struct Filter<F> {
    inner: F,
    rules: Rules,
    /// The mount's own path as the rules see it, see [`FilterConfig::root`].
    root: String,
    known: RwLock<HashMap<u64, Known>>,
    audit_log: AuditLog,
    /// Paths already in the audit log, so a loop over a hidden dir doesn't
    /// flood it.
    reported: Mutex<HashSet<String>>,
}

fn err(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

/// Whether `flags` from an open could change the file.
const fn wants_write(flags: u32) -> bool {
    let flags = i32::from_ne_bytes(flags.to_ne_bytes());
    flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0
}

const SETID: u32 = libc::S_ISUID | libc::S_ISGID;

impl<F: FileSystem<Inode = u64, Handle = u64>> Filter<F> {
    /// Apply `rules` in front of `inner`, which serves the directory `root`
    /// as the rules see it, logging refusals to `audit_log`.
    pub fn new(inner: F, rules: Rules, root: String, audit_log: AuditLog) -> Self {
        let known = HashMap::from([(
            ROOT_ID,
            Known {
                path: root.clone(),
                lookups: 1,
            },
        )]);
        Self {
            inner,
            rules,
            root,
            known: RwLock::new(known),
            audit_log,
            reported: Mutex::new(HashSet::new()),
        }
    }

    fn path(&self, inode: u64) -> io::Result<String> {
        // An inode the filter never saw a name for is one it can't judge.
        self.known
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&inode)
            .map(|known| known.path.clone())
            .ok_or_else(|| err(libc::EACCES))
    }

    fn child(&self, parent: u64, name: &CStr) -> io::Result<String> {
        let name = name.to_str().map_err(|_| err(libc::EINVAL))?;
        // The guest kernel resolves `.` and `..` itself and never sends them.
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(err(libc::EINVAL));
        }
        let parent = self.path(parent)?;
        Ok(if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        })
    }

    /// Record a lookup the kernel now holds on `inode`, known as `path`.
    fn remember(&self, inode: u64, path: String) {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = known.get_mut(&inode) {
            entry.path = path;
            entry.lookups += 1;
        } else {
            known.insert(inode, Known { path, lookups: 1 });
        }
    }

    fn forget_lookups(&self, inode: u64, count: u64) {
        if inode == ROOT_ID {
            return;
        }
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = known.get_mut(&inode) {
            entry.lookups = entry.lookups.saturating_sub(count);
            if entry.lookups == 0 {
                known.remove(&inode);
            }
        }
    }

    fn report(&self, path: &str, op: &str, reason: &str) {
        let first = {
            let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
            reported.len() < MAX_REPORTED && reported.insert(path.to_string())
        };
        if first {
            log::info!("project filter refused {op} on {path}: {reason}");
            audit(
                &self.audit_log,
                "fs_deny",
                &[("path", path), ("op", op), ("reason", reason)],
            );
        }
    }

    /// Refuse to change `path`: `ENOENT` if it's hidden, `EACCES` if it's
    /// fixed in place.
    fn check_write(&self, path: &str, op: &str) -> io::Result<()> {
        if self.rules.hidden(path) {
            self.report(path, op, "hidden");
            return Err(err(libc::ENOENT));
        }
        if self.rules.fixed(path) {
            self.report(path, op, "read_only");
            return Err(err(libc::EACCES));
        }
        Ok(())
    }

    /// Like [`Self::check_write`], for an `op` that leaves `path` where it is:
    /// creating a directory or changing attributes. That's fine for a directory
    /// above a read-only path, since what's in it stays read-only.
    fn check_in_place(&self, path: &str, op: &str) -> io::Result<()> {
        if self.rules.hidden(path) || self.rules.read_only(path) {
            return self.check_write(path, op);
        }
        Ok(())
    }

    /// Move the paths the filter knows from `old` to `new`, and the other
    /// way round too when `exchange` says the two swapped places.
    fn rename_known(&self, old: &str, new: &str, exchange: bool) {
        let rename = |path: &str, from: &str, to: &str| {
            if path == from {
                Some(to.to_string())
            } else {
                path.strip_prefix(&format!("{from}/"))
                    .map(|rest| format!("{to}/{rest}"))
            }
        };
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        for entry in known.values_mut() {
            if let Some(moved) = rename(&entry.path, old, new) {
                entry.path = moved;
            } else if exchange && let Some(moved) = rename(&entry.path, new, old) {
                entry.path = moved;
            }
        }
    }

    /// `dir/name`, or `None` for a name that isn't UTF-8, which `lookup`
    /// refuses and listings leave out.
    fn join(dir: &str, name: &[u8]) -> Option<String> {
        let name = std::str::from_utf8(name).ok()?;
        Some(if dir.is_empty() {
            name.to_string()
        } else {
            format!("{dir}/{name}")
        })
    }

    /// Refuse a symlink at `path` to `target` that a host tool following it
    /// could use to read or write somewhere the rules protect: an absolute
    /// target, one that climbs out of the share, or one that names a hidden
    /// or read-only path. Git never makes links in a git directory, so none go
    /// there.
    fn check_symlink(&self, path: &str, target: &CStr) -> io::Result<()> {
        if self.rules.git_writes(path) {
            self.report(path, "symlink", "read_only");
            return Err(err(libc::EACCES));
        }
        match link_target(path, target, &self.root) {
            Some(resolved) if !self.rules.hidden(&resolved) && !self.rules.read_only(&resolved) => {
                Ok(())
            }
            _ => {
                self.report(path, "symlink", "link_target");
                Err(err(libc::EACCES))
            }
        }
    }
}

/// Where a symlink at `path` to `target` points, relative to the same directory
/// as `path`. `None` for a target that isn't UTF-8, is absolute or leaves the
/// mount at `root`.
fn link_target(path: &str, target: &CStr, root: &str) -> Option<String> {
    let target = target.to_str().ok()?;
    if target.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    let resolved = parts.join("/");
    // `Path` compares whole names, so `config2` isn't inside `config`.
    if !Path::new(&resolved).starts_with(root) {
        return None;
    }
    Some(resolved)
}

/// Most paths the filter reports once, so a loop over a hidden dir doesn't
/// flood the audit log. Past this many it stops remembering them.
const MAX_REPORTED: usize = 10_000;

impl<F: FileSystem<Inode = u64, Handle = u64>> FileSystem for Filter<F> {
    type Inode = u64;
    type Handle = u64;

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        self.inner.init(capable)
    }

    fn destroy(&self) {
        self.inner.destroy();
    }

    fn lookup(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<Entry> {
        let path = self.child(parent, name)?;
        if self.rules.hidden(&path) {
            self.report(&path, "lookup", "hidden");
            return Err(err(libc::ENOENT));
        }
        let entry = self.inner.lookup(ctx, parent, name)?;
        self.remember(entry.inode, path);
        Ok(entry)
    }

    fn forget(&self, ctx: &Context, inode: u64, count: u64) {
        self.forget_lookups(inode, count);
        self.inner.forget(ctx, inode, count);
    }

    fn batch_forget(&self, ctx: &Context, requests: Vec<(u64, u64)>) {
        for (inode, count) in &requests {
            self.forget_lookups(*inode, *count);
        }
        self.inner.batch_forget(ctx, requests);
    }

    fn getattr(
        &self,
        ctx: &Context,
        inode: u64,
        handle: Option<u64>,
    ) -> io::Result<(stat64, Duration)> {
        self.inner.getattr(ctx, inode, handle)
    }

    fn setattr(
        &self,
        ctx: &Context,
        inode: u64,
        mut attr: stat64,
        handle: Option<u64>,
        valid: SetattrValid,
    ) -> io::Result<(stat64, Duration)> {
        let path = self.path(inode)?;
        self.check_in_place(&path, "setattr")?;
        attr.st_mode &= !SETID;
        self.inner.setattr(ctx, inode, attr, handle, valid)
    }

    fn readlink(&self, ctx: &Context, inode: u64) -> io::Result<Vec<u8>> {
        self.inner.readlink(ctx, inode)
    }

    fn symlink(
        &self,
        ctx: &Context,
        linkname: &CStr,
        parent: u64,
        name: &CStr,
    ) -> io::Result<Entry> {
        let path = self.child(parent, name)?;
        self.check_write(&path, "symlink")?;
        self.check_symlink(&path, linkname)?;
        let entry = self.inner.symlink(ctx, linkname, parent, name)?;
        self.remember(entry.inode, path);
        Ok(entry)
    }

    fn mknod(
        &self,
        ctx: &Context,
        parent: u64,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
    ) -> io::Result<Entry> {
        let path = self.child(parent, name)?;
        self.check_write(&path, "mknod")?;
        // A FIFO or device in the project could hang or misdirect host
        // tools that open it. Sockets and plain files are fine.
        if matches!(
            mode & libc::S_IFMT,
            libc::S_IFIFO | libc::S_IFCHR | libc::S_IFBLK
        ) || self.rules.git_writes(&path)
        {
            self.report(&path, "mknod", "special_file");
            return Err(err(libc::EACCES));
        }
        let entry = self
            .inner
            .mknod(ctx, parent, name, mode & !SETID, rdev, umask)?;
        self.remember(entry.inode, path);
        Ok(entry)
    }

    fn mkdir(
        &self,
        ctx: &Context,
        parent: u64,
        name: &CStr,
        mode: u32,
        umask: u32,
    ) -> io::Result<Entry> {
        let path = self.child(parent, name)?;
        self.check_in_place(&path, "mkdir")?;
        let entry = self.inner.mkdir(ctx, parent, name, mode & !SETID, umask)?;
        self.remember(entry.inode, path);
        Ok(entry)
    }

    fn unlink(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
        self.check_write(&self.child(parent, name)?, "unlink")?;
        self.inner.unlink(ctx, parent, name)
    }

    fn rmdir(&self, ctx: &Context, parent: u64, name: &CStr) -> io::Result<()> {
        self.check_write(&self.child(parent, name)?, "rmdir")?;
        self.inner.rmdir(ctx, parent, name)
    }

    fn rename(
        &self,
        ctx: &Context,
        olddir: u64,
        oldname: &CStr,
        newdir: u64,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        let old = self.child(olddir, oldname)?;
        let new = self.child(newdir, newname)?;
        self.check_write(&old, "rename")?;
        self.check_write(&new, "rename")?;
        // Whatever is in a git directory has to have been made there, so a link
        // or another name for a project file can't take a path host git writes,
        // like `COMMIT_EDITMSG`. And it has to stay there, since a folder like
        // `refs/remotes/origin` brings a `HEAD` with it.
        let (from_git, to_git) = (self.rules.git_writes(&old), self.rules.git_writes(&new));
        if from_git != to_git {
            let git_path = if from_git { &old } else { &new };
            self.report(git_path, "rename", "read_only");
            return Err(err(libc::EACCES));
        }
        // A moved symlink resolves from its new place.
        if let Ok(entry) = self.inner.lookup(ctx, olddir, oldname) {
            let is_link = entry.attr.st_mode & libc::S_IFMT == libc::S_IFLNK;
            let target = if is_link {
                Some(self.inner.readlink(ctx, entry.inode))
            } else {
                None
            };
            self.inner.forget(ctx, entry.inode, 1);
            if let Some(target) = target {
                let target = std::ffi::CString::new(target?).map_err(|_| err(libc::EINVAL))?;
                self.check_symlink(&new, &target)?;
            }
        }
        self.inner
            .rename(ctx, olddir, oldname, newdir, newname, flags)?;
        self.rename_known(&old, &new, flags & libc::RENAME_EXCHANGE != 0);
        Ok(())
    }

    fn link(&self, ctx: &Context, inode: u64, newparent: u64, newname: &CStr) -> io::Result<Entry> {
        self.check_write(&self.path(inode)?, "link")?;
        let source = self.path(inode)?;
        let path = self.child(newparent, newname)?;
        self.check_write(&path, "link")?;
        // Git moves new objects into place with a hard link from a temporary
        // file next to them. A link from anywhere else could make a file git
        // writes on the host, like `COMMIT_EDITMSG`, another name for a
        // project file.
        if self.rules.git_writes(&path) && !self.rules.git_writes(&source) {
            self.report(&path, "link", "read_only");
            return Err(err(libc::EACCES));
        }
        let entry = self.inner.link(ctx, inode, newparent, newname)?;
        self.remember(entry.inode, path);
        Ok(entry)
    }

    fn open(
        &self,
        ctx: &Context,
        inode: u64,
        flags: u32,
        fuse_flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions, Option<u32>)> {
        let path = self.path(inode)?;
        if self.rules.hidden(&path) {
            self.report(&path, "open", "hidden");
            return Err(err(libc::ENOENT));
        }
        if wants_write(flags) {
            self.check_write(&path, "open")?;
        }
        self.inner.open(ctx, inode, flags, fuse_flags)
    }

    fn create(
        &self,
        ctx: &Context,
        parent: u64,
        name: &CStr,
        mut args: CreateIn,
    ) -> io::Result<(Entry, Option<u64>, OpenOptions, Option<u32>)> {
        let path = self.child(parent, name)?;
        self.check_write(&path, "create")?;
        args.mode &= !SETID;
        let created = self.inner.create(ctx, parent, name, args)?;
        self.remember(created.0.inode, path);
        Ok(created)
    }

    fn read(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        w: &mut dyn ZeroCopyWriter,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        flags: u32,
    ) -> io::Result<usize> {
        self.inner
            .read(ctx, inode, handle, w, size, offset, lock_owner, flags)
    }

    fn write(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        r: &mut dyn ZeroCopyReader,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        delayed_write: bool,
        flags: u32,
        fuse_flags: u32,
    ) -> io::Result<usize> {
        self.inner.write(
            ctx,
            inode,
            handle,
            r,
            size,
            offset,
            lock_owner,
            delayed_write,
            flags,
            fuse_flags,
        )
    }

    fn flush(&self, ctx: &Context, inode: u64, handle: u64, lock_owner: u64) -> io::Result<()> {
        self.inner.flush(ctx, inode, handle, lock_owner)
    }

    fn fsync(&self, ctx: &Context, inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        self.inner.fsync(ctx, inode, datasync, handle)
    }

    fn fallocate(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        self.inner
            .fallocate(ctx, inode, handle, mode, offset, length)
    }

    fn release(
        &self,
        ctx: &Context,
        inode: u64,
        flags: u32,
        handle: u64,
        flush: bool,
        flock_release: bool,
        lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.inner
            .release(ctx, inode, flags, handle, flush, flock_release, lock_owner)
    }

    fn statfs(&self, ctx: &Context, inode: u64) -> io::Result<statvfs64> {
        self.inner.statfs(ctx, inode)
    }

    fn setxattr(
        &self,
        ctx: &Context,
        inode: u64,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        self.check_in_place(&self.path(inode)?, "setxattr")?;
        self.inner.setxattr(ctx, inode, name, value, flags)
    }

    fn getxattr(
        &self,
        ctx: &Context,
        inode: u64,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        self.inner.getxattr(ctx, inode, name, size)
    }

    fn listxattr(&self, ctx: &Context, inode: u64, size: u32) -> io::Result<ListxattrReply> {
        self.inner.listxattr(ctx, inode, size)
    }

    fn removexattr(&self, ctx: &Context, inode: u64, name: &CStr) -> io::Result<()> {
        self.check_in_place(&self.path(inode)?, "removexattr")?;
        self.inner.removexattr(ctx, inode, name)
    }

    fn opendir(
        &self,
        ctx: &Context,
        inode: u64,
        flags: u32,
    ) -> io::Result<(Option<u64>, OpenOptions)> {
        self.inner.opendir(ctx, inode, flags)
    }

    fn readdir(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry) -> io::Result<usize>,
    ) -> io::Result<()> {
        let dir = self.path(inode)?;
        self.inner
            .readdir(ctx, inode, handle, size, offset, &mut |entry: DirEntry| {
                // Any non-zero count tells the passthrough to carry on.
                match Self::join(&dir, entry.name) {
                    Some(path) if !self.rules.hidden(&path) => add_entry(entry),
                    _ => Ok(1),
                }
            })
    }

    fn readdirplus(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry, Entry) -> io::Result<usize>,
    ) -> io::Result<()> {
        let dir = self.path(inode)?;
        self.inner.readdirplus(
            ctx,
            inode,
            handle,
            size,
            offset,
            &mut |dir_entry: DirEntry, entry: Entry| {
                let dot = matches!(dir_entry.name, b"." | b"..");
                let path = Self::join(&dir, dir_entry.name).unwrap_or_default();
                if !dot && (path.is_empty() || self.rules.hidden(&path)) {
                    // The passthrough took a lookup for this entry that the
                    // kernel will never get, and so never forget.
                    self.inner.forget(ctx, entry.inode, 1);
                    return Ok(1);
                }
                let inode = entry.inode;
                let added = add_entry(dir_entry, entry)?;
                if added > 0 && !dot {
                    self.remember(inode, path);
                }
                Ok(added)
            },
        )
    }

    fn fsyncdir(&self, ctx: &Context, inode: u64, datasync: bool, handle: u64) -> io::Result<()> {
        self.inner.fsyncdir(ctx, inode, datasync, handle)
    }

    fn releasedir(&self, ctx: &Context, inode: u64, flags: u32, handle: u64) -> io::Result<()> {
        self.inner.releasedir(ctx, inode, flags, handle)
    }

    fn access(&self, ctx: &Context, inode: u64, mask: u32) -> io::Result<()> {
        self.inner.access(ctx, inode, mask)
    }

    fn lseek(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        self.inner.lseek(ctx, inode, handle, offset, whence)
    }

    fn getlk(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        owner: u64,
        lock: FileLock,
        flags: u32,
    ) -> io::Result<FileLock> {
        self.inner.getlk(ctx, inode, handle, owner, lock, flags)
    }

    fn setlk(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        owner: u64,
        lock: FileLock,
        flags: u32,
    ) -> io::Result<()> {
        self.inner.setlk(ctx, inode, handle, owner, lock, flags)
    }

    fn setlkw(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        owner: u64,
        lock: FileLock,
        flags: u32,
    ) -> io::Result<()> {
        self.inner.setlkw(ctx, inode, handle, owner, lock, flags)
    }

    fn ioctl(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        flags: u32,
        cmd: u32,
        data: IoctlData,
        out_size: u32,
    ) -> io::Result<IoctlData<'_>> {
        self.inner
            .ioctl(ctx, inode, handle, flags, cmd, data, out_size)
    }

    fn bmap(&self, ctx: &Context, inode: u64, block: u64, blocksize: u32) -> io::Result<u64> {
        self.inner.bmap(ctx, inode, block, blocksize)
    }

    fn poll(
        &self,
        ctx: &Context,
        inode: u64,
        handle: u64,
        khandle: u64,
        flags: u32,
        events: u32,
    ) -> io::Result<u32> {
        self.inner.poll(ctx, inode, handle, khandle, flags, events)
    }

    fn notify_reply(&self) -> io::Result<()> {
        self.inner.notify_reply()
    }

    /// The filter runs as you, so files the guest creates are yours
    /// whatever user asked for them. With uid 0 the passthrough doesn't try
    /// to switch to the caller's uid and back, which only works as root.
    fn id_remap(&self, ctx: &mut Context) -> io::Result<()> {
        ctx.uid = 0;
        ctx.gid = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(hide: &[&str], read_only: &[&str]) -> Rules {
        let hide: Vec<String> = hide.iter().map(ToString::to_string).collect();
        let read_only: Vec<String> = read_only.iter().map(ToString::to_string).collect();
        Rules::new(&hide, &read_only).unwrap()
    }

    #[test]
    fn a_pattern_without_a_slash_matches_at_any_depth() {
        let rules = rules(&[".env", "*.key"], &[]);
        for path in [".env", "app/.env", "a/b/server.key"] {
            assert!(rules.hidden(path), "{path}");
        }
        for path in [".envrc", "env", "key", "server.key.pub"] {
            assert!(!rules.hidden(path), "{path}");
        }
    }

    #[test]
    fn a_pattern_with_a_slash_is_anchored_at_the_root() {
        let rules = rules(&["/secrets", "config/local.toml"], &[]);
        assert!(rules.hidden("secrets"));
        assert!(rules.hidden("secrets/db.toml"));
        assert!(rules.hidden("config/local.toml"));
        assert!(!rules.hidden("app/secrets"));
        assert!(!rules.hidden("app/config/local.toml"));
    }

    #[test]
    fn a_reanchored_pattern_covers_the_same_path_from_further_up() {
        for dir in ["web", "packages/web", "app/[slug]", "{{name}}", r"a\b*"] {
            let secrets = reanchor_pattern("/secrets/", Path::new(dir));
            let config = reanchor_pattern("config/*.toml", Path::new(dir));

            let rules = rules(&[&secrets, &config], &[]);

            assert!(rules.hidden(&format!("{dir}/secrets/key")), "{dir}");
            assert!(rules.hidden(&format!("{dir}/config/local.toml")), "{dir}");
            assert!(!rules.hidden(&format!("{dir}/src/secrets")), "{dir}");
            assert!(!rules.hidden("secrets/key"), "{dir}");
        }
    }

    #[test]
    fn a_pattern_for_any_depth_stays_the_same() {
        for pattern in [".env", "secrets/", "**/local/key"] {
            assert_eq!(reanchor_pattern(pattern, Path::new("web")), pattern);
        }
    }

    #[test]
    fn a_mount_goes_by_the_projects_paths_or_its_own_name() {
        let project = Path::new("/home/you/app");
        for (source, base, root) in [
            ("/home/you/app", "/home/you/app", ""),
            ("/home/you/app/docs/api", "/home/you/app", "docs/api"),
            ("/home/you", "/home", "you"),
            ("/home/you/app2", "/home/you", "app2"),
            ("/", "/", ""),
        ] {
            assert_eq!(
                base_and_root(Path::new(source), project),
                (Path::new(base), Path::new(root)),
                "{source}"
            );
        }
    }

    #[test]
    fn a_pattern_starts_at_the_project_and_at_the_top_of_a_mount() {
        let patterns = ["/secrets".to_string(), ".env".to_string()];
        let project = Path::new("/home/you/app");
        for (source, expected) in [
            ("/home/you/app", &["/secrets", ".env"][..]),
            ("/home/you/app/web", &["/web/secrets", ".env", "/secrets"]),
            ("/home/you", &["/you/secrets", ".env", "/you/app/secrets"]),
            ("/srv/data", &["/data/secrets", ".env"]),
        ] {
            assert_eq!(
                patterns_for_mount(&patterns, Path::new(source), project),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn a_link_that_leaves_the_mount_has_no_target() {
        for (target, resolved) in [
            (c"b.toml", Some("config/b.toml")),
            (c"../config/b.toml", Some("config/b.toml")),
            (c"../app/main.py", None),
            (c"../config2/b.toml", None),
            (c"../../etc/passwd", None),
            (c"/etc/passwd", None),
        ] {
            assert_eq!(
                link_target("config/link", target, "config").as_deref(),
                resolved,
                "{target:?}"
            );
        }
    }

    /// The built-in list isn't rewritten when a policy mounts the whole
    /// checkout.
    #[test]
    fn builtin_patterns_match_at_any_depth() {
        for pattern in BUILTIN_READ_ONLY {
            assert_eq!(reanchor_pattern(pattern, Path::new("web")), *pattern);
        }
    }

    #[test]
    fn star_stays_in_one_directory_and_double_star_does_not() {
        let rules = rules(&[".venv/lib/python*/site-packages/internal"], &[]);
        assert!(rules.hidden(".venv/lib/python3.13/site-packages/internal/__init__.py"));
        assert!(!rules.hidden(".venv/lib/python3/x/site-packages/internal"));
    }

    #[test]
    fn the_directories_above_a_read_only_path_are_fixed_but_writable() {
        let rules = rules(&[], &["**/.claude/settings*.json", "/.git/hooks"]);
        assert!(rules.read_only(".claude/settings.local.json"));
        assert!(rules.read_only("app/.claude/settings.json"));
        assert!(rules.read_only(".git/hooks/pre-commit"));
        for path in [".claude", "app/.claude", ".git"] {
            assert!(rules.fixed(path) && !rules.read_only(path), "{path}");
        }
        assert!(!rules.fixed(".claude/commands"));
        assert!(!rules.fixed("app"));
    }

    #[test]
    fn builtin_list_covers_what_the_host_runs() {
        let rules = Rules::new(
            &[],
            &read_only_patterns(&[], &GitPaths::default(), Path::new("/project")),
        )
        .unwrap();
        for path in [
            ".git/hooks/pre-commit",
            ".git/config",
            ".git/config.worktree",
            ".git/commondir",
            ".git/info/attributes",
            ".git/worktrees/x/commondir",
            ".git/modules/vendor/lib/hooks/post-checkout",
            ".git/modules/vendor/lib/config",
            ".git/modules/vendor/objects/config",
            ".git/rebase-merge/git-rebase-todo",
            ".git/sequencer/todo",
            ".git/config.lock",
            ".devcontainer.json",
            ".vscode/mcp.json",
            ".cursor/mcp.json",
            "vendor/x/.git/hooks/pre-commit",
            "sub/.git",
            "sub/.git/config",
            ".envrc.local",
            ".devcontainer/devcontainer.json",
            "app.code-workspace",
            ".claude/hooks/check.sh",
            "lefthook.yml",
            "mise/config.toml",
            "web/mise/config.toml",
            "mise/config.local.toml",
            "mise/conf.d/tools.toml",
            ".mise/config.toml",
            ".envrc",
            "web/.envrc",
            ".vscode/tasks.json",
            "web/.vscode/settings.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".mcp.json",
            ".codex/config.toml",
            ".pi/extensions/x.ts",
            "redan.toml",
            ".pre-commit-config.yaml",
            ".husky/pre-commit",
            "mise.toml",
            "mise.local.toml",
            ".config/mise/config.toml",
        ] {
            assert!(rules.read_only(path), "{path}");
        }
        for path in [
            "src/main.rs",
            ".git/HEAD",
            ".git/index",
            ".git/index.lock",
            ".git/objects/ab/cdef",
            ".git/refs/heads/main",
            ".git/logs/HEAD",
            ".git/COMMIT_EDITMSG",
            ".git/index.stash.123",
            ".git/MERGE_HEAD.lock",
            ".git/MERGE_RR.lock",
            ".git/packed-refs.new",
            "vendor/x/.git/refs/heads/main",
            ".claude/commands/x.md",
        ] {
            assert!(!rules.fixed(path), "{path}");
        }
    }

    /// Renaming a parent would take an anchored hidden path out of its
    /// rule's reach.
    #[test]
    fn the_directories_above_an_anchored_hide_pattern_are_fixed() {
        let rules = rules(&["config/local.toml"], &[]);
        assert!(rules.fixed("config"));
        assert!(!rules.fixed("config/other.toml"));
    }

    #[test]
    fn a_bang_pattern_makes_part_of_a_read_only_path_writable() {
        let rules = rules(&[], &["/build/", "!/build/cache"]);
        assert!(rules.read_only("build/out.txt"));
        assert!(!rules.read_only("build/cache/x"));
        assert!(rules.read_only("build"));
    }

    /// The rules in a mount of `/project` with the git directory `git_dir`,
    /// hooks in `.bare/lfs/hooks`, and `files` from `[files]`.
    fn rules_with_git(git_dir: &str, files: &[&str]) -> Rules {
        let git = GitPaths {
            protected: vec!["/project/.bare/lfs/hooks".into()],
            git_dirs: vec![git_dir.into()],
        };
        let files: Vec<String> = files.iter().map(ToString::to_string).collect();
        Rules::new(
            &[],
            &read_only_patterns(&files, &git, Path::new("/project")),
        )
        .unwrap()
    }

    #[test]
    fn a_git_directory_can_have_another_name() {
        // `/project` is a mount of a bare repository itself.
        for (git_dir, prefix) in [
            ("/project/.bare", ".bare/"),
            ("/project/a/[x].git", "a/[x].git/"),
            ("/project", ""),
            ("/elsewhere", "sub/.git/"),
        ] {
            let rules = rules_with_git(git_dir, &[]);
            for name in [
                "HEAD",
                "COMMIT_EDITMSG",
                "refs/heads/x",
                "logs/HEAD",
                "index.lock",
            ] {
                assert!(
                    rules.git_writes(&format!("{prefix}{name}")),
                    "{prefix}{name}"
                );
            }
            assert!(
                rules.read_only(&format!("{prefix}objects/info/alternates")),
                "{prefix}"
            );
        }
    }

    /// Worktrees can be right inside a bare repository.
    #[test]
    fn only_the_names_git_uses_are_git_files() {
        let rules = rules_with_git("/project/.bare", &[]);
        for path in [
            ".bare",
            ".bare/main",
            ".bare/main/refs/x",
            ".bare2/refs/x",
            "sub/.bare/refs/x",
        ] {
            assert!(!rules.git_writes(path) && !rules.read_only(path), "{path}");
        }
    }

    #[test]
    fn a_head_is_read_only_outside_of_git_directories() {
        let rules = rules_with_git("/project/.bare", &[]);
        for path in ["HEAD", "docs/HEAD", ".bare/main/HEAD", "x.git/HEAD"] {
            assert!(rules.read_only(path) && rules.fixed(path), "{path}");
        }
        assert!(!rules.read_only("HEAD.md"));
    }

    #[test]
    fn your_rules_dont_stop_git_and_git_doesnt_open_its_hooks() {
        let rules = rules_with_git("/project/.bare", &["*.lock", "lfs", "!.envrc"]);
        assert!(rules.read_only("uv.lock") && rules.read_only("docs/lfs"));
        assert!(rules.read_only(".envrc"));
        for path in [".git/index.lock", ".bare/index.lock", ".bare/lfs/objects/x"] {
            assert!(rules.git_writes(path), "{path}");
        }
        assert!(rules.read_only(".bare/lfs/hooks/pre-commit"));
    }

    #[test]
    fn an_invalid_pattern_is_named_in_the_error() {
        let err = Rules::new(&["[".into()], &[]).err().unwrap();
        assert!(err.starts_with("invalid pattern \"[\": "), "{err}");
    }

    #[test]
    fn opening_for_write_or_truncate_counts_as_a_write() {
        let flag = |f: i32| u32::from_ne_bytes(f.to_ne_bytes());
        assert!(!wants_write(flag(libc::O_RDONLY)));
        assert!(wants_write(flag(libc::O_WRONLY)));
        assert!(wants_write(flag(libc::O_RDWR)));
        assert!(wants_write(flag(libc::O_RDONLY | libc::O_TRUNC)));
    }
}
