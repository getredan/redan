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
use std::ffi::{CStr, OsStr};
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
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

/// Paths the host runs or reads as configuration without asking.
///
/// A hijacked agent could plant code there that runs as you, so they're
/// read-only in every session, together with [`GIT_ONLY`]. Each pattern matches
/// at any depth, since the directory you work in can be anywhere below the mount,
/// but not in `node_modules`: packages ship such files, and npm has to write them.
const BUILT_IN: &[&str] = &[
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

/// What belongs to git: everything in a `.git` directory, and a `HEAD` anywhere.
/// The guest can only write the [`GIT_FILES`] and [`GIT_FOLDERS`] in there.
///
/// Git takes a directory with a `HEAD` file as a repository and runs the
/// programs its config names. If the guest can't make a `HEAD`, it can't make a
/// repository.
const GIT_ONLY: &[&str] = &["**/.git", "**/.git/**", "**/HEAD"];

/// Names another repository, and `git fetch` runs git in there. It's in a folder
/// that git writes to.
const GIT_ALTERNATES: &str = "**/.git/objects/info/alternates";

/// The files and folders git writes right in its directory in daily use, apart
/// from the folders in [`GIT_FOLDERS`].
///
/// Everything else there can decide what git runs on the host, like `config`,
/// `hooks`, `commondir`, `info` and `worktrees`. `git commit` applies the stash
/// that `MERGE_AUTOSTASH` names, which can change any file. Submodules' git
/// directories under `modules` are read-only as a whole, since a pattern can't
/// tell where one of them ends.
///
/// The todo lists of a rebase or a cherry-pick can run commands too, but only once
/// you continue it.
const GIT_FILES: &[&str] = &[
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
    "REBASE_HEAD",
    "BISECT_*",
    "COMMIT_EDITMSG",
    "SQUASH_MSG",
    "TAG_EDITMSG",
    "NOTES_EDITMSG",
    "EDIT_DESCRIPTION",
    "ADD_EDIT.patch",
    "addp-hunk-edit.diff",
    "index",
    "index.*",
    "next-index-*",
    "packed-refs",
    "packed-refs.new",
    "shallow",
    "gc.pid",
    "gc.log",
    "logs",
    "logs/HEAD",
    "lfs",
    "lfs/lockcache.db",
];

/// The folders in which git writes any file. `logs` and `lfs` aren't in here,
/// since a worktree of a bare repository can have such a name.
const GIT_FOLDERS: &[&str] = &[
    "objects",
    "refs",
    "logs/refs",
    "rr-cache",
    "rebase-apply",
    "rebase-merge",
    "sequencer",
    "reftable",
    "lfs/objects",
    "lfs/tmp",
    "lfs/incomplete",
    "lfs/cache",
    "lfs/logs",
    "lfs/bad",
];

/// What a path inside a git directory starts with, as a glob: one for every
/// `.git` and one for each of `git_dirs`.
fn git_prefixes(git_dirs: &[String]) -> Vec<String> {
    let mut prefixes = vec!["**/.git/".to_string()];
    for git_dir in git_dirs {
        if git_dir.is_empty() {
            // The mount is the git directory itself.
            prefixes.push(String::new());
        } else {
            prefixes.push(format!("{}/", escape_path(Path::new(git_dir))));
        }
    }
    prefixes
}

/// Hide and read-only rules, as gitignore-style patterns relative to the
/// base directory, see [`base_and_root`].
///
/// A pattern without a `/`, or with one only at the end, matches at any
/// depth. Any other pattern is anchored at the base, and a leading `/` only
/// makes that explicit. `*` doesn't cross a `/`, `**` does, and a pattern also
/// covers everything below what it matches.
///
/// In a git directory, git's own files are writable, unless a read-only pattern
/// is anchored, starts with `**/.git/` or covers the whole directory. A pattern
/// like `docs/` doesn't keep git from writing a branch with that name. redan's own
/// patterns count there too, see [`BUILT_IN`].
pub struct Rules {
    hide: Patterns,
    read_only: Patterns,
    /// Those of the read-only patterns that also count for git's own files.
    read_only_in_git: GlobSet,
    /// [`BUILT_IN`], which counts everywhere apart from `node_modules`.
    built_in: Patterns,
    /// What belongs to git, see [`GIT_ONLY`].
    git_only: GlobSet,
    /// What git writes, see [`GIT_FILES`] and [`GIT_FOLDERS`].
    git_files: GlobSet,
    /// The git directories with another name than `.git`, like `.bare`.
    git_dirs: Vec<String>,
}

/// What a list of patterns matches.
struct Patterns {
    matches: GlobSet,
    /// The directories above each anchored pattern. Renaming or removing one
    /// would move what's below it out of the rule's reach, and let the guest put
    /// its own in place.
    parents: GlobSet,
}

impl Patterns {
    fn new(patterns: &[String]) -> Result<Self, String> {
        let mut matches = Vec::new();
        let mut parents = Vec::new();
        for pattern in patterns {
            matches.extend(with_children(pattern));
            parents.extend(parents_of(pattern));
        }
        Ok(Self {
            matches: glob_set(&matches)?,
            parents: glob_set(&parents)?,
        })
    }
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

/// Absolute `paths` as the rules see them in a mount whose paths start at
/// `base`. Leaves out what's outside it.
#[must_use]
pub fn paths_below(paths: &[PathBuf], base: &Path) -> Vec<String> {
    let mut below = Vec::new();
    for path in paths {
        if let Ok(inside) = path.strip_prefix(base) {
            below.push(inside.to_string_lossy().into_owned());
        }
    }
    below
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

/// The directory `path` is in. It's empty at the top.
fn parent_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// The start of `path` up to the first `node_modules`, or all of it. A rule for
/// `.claude/hooks/` covers the packages in there, since the hooks use them.
fn outside_node_modules(path: &str) -> &Path {
    let path = Path::new(path);
    let mut outside = path;
    // From `path` upwards, so the last one found is the first in the path.
    for dir in path.ancestors() {
        if dir.ends_with("node_modules") {
            outside = dir.parent().unwrap_or(dir);
        }
    }
    outside
}

fn in_node_modules(path: &str) -> bool {
    outside_node_modules(path) != Path::new(path)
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
    /// Rules for `hide` and `read_only` patterns. The paths in `git_dirs` are git
    /// directories. One called `.git` doesn't have to be listed.
    ///
    /// # Errors
    ///
    /// Returns a message naming the pattern if one isn't a valid glob.
    pub fn new(hide: &[String], read_only: &[String], git_dirs: &[String]) -> Result<Self, String> {
        let built_in: Vec<String> = BUILT_IN.iter().map(ToString::to_string).collect();
        let mut read_only = read_only.to_vec();
        read_only.push(GIT_ALTERNATES.to_string());
        let mut read_only_in_git_globs = Vec::new();
        for pattern in &read_only {
            let anchored = !base_glob(pattern).starts_with("**/");
            if anchored || pattern.starts_with("**/.git/") {
                read_only_in_git_globs.extend(with_children(pattern));
            }
        }
        let mut git_only_globs = Vec::new();
        for glob in GIT_ONLY {
            git_only_globs.push((*glob, (*glob).to_string()));
        }
        let mut git_file_globs = Vec::new();
        for prefix in git_prefixes(git_dirs) {
            for name in GIT_FILES {
                git_file_globs.push((*name, format!("{prefix}{name}")));
                // Git writes a file as `<name>.lock` first and then renames it.
                git_file_globs.push((*name, format!("{prefix}{name}.lock")));
            }
            for name in GIT_FOLDERS {
                git_file_globs.push((*name, format!("{prefix}{name}")));
                git_file_globs.push((*name, format!("{prefix}{name}/**")));
            }
        }
        Ok(Self {
            hide: Patterns::new(hide)?,
            read_only: Patterns::new(&read_only)?,
            read_only_in_git: glob_set(&read_only_in_git_globs)?,
            built_in: Patterns::new(&built_in)?,
            git_only: glob_set(&git_only_globs)?,
            git_files: glob_set(&git_file_globs)?,
            git_dirs: git_dirs.to_vec(),
        })
    }

    /// Whether `path`, relative to the base, is hidden.
    #[must_use]
    pub fn hidden(&self, path: &str) -> bool {
        self.hide.matches.is_match(path)
    }

    /// Whether `path`, relative to the base, is read-only.
    #[must_use]
    pub fn read_only(&self, path: &str) -> bool {
        if self.built_in.matches.is_match(outside_node_modules(path)) {
            return true;
        }
        if self.git_writes(path) {
            return self.read_only_in_git.is_match(path) || self.in_read_only_git_dir(path);
        }
        self.git_only.is_match(path) || self.read_only.matches.is_match(path)
    }

    /// Whether `path` is something git writes in one of its directories.
    fn git_writes(&self, path: &str) -> bool {
        // A worktree can be in one of its folders, and no branch is called `.git`.
        let is_git = path.rsplit('/').next() == Some(".git");
        self.git_files.is_match(path) && !is_git
    }

    fn is_git_dir(&self, path: &str) -> bool {
        path.rsplit('/').next() == Some(".git") || self.git_dirs.iter().any(|dir| dir == path)
    }

    /// Whether `path` is in a git directory that a read-only pattern covers as a
    /// whole. Every git directory has a `HEAD`, so that's what has to match.
    fn in_read_only_git_dir(&self, path: &str) -> bool {
        let mut dir = path;
        while !dir.is_empty() {
            dir = parent_of(dir);
            if self.is_git_dir(dir) {
                let head = Path::new(dir).join("HEAD");
                if self.read_only.matches.is_match(head) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether `path` is right in a git directory with another name than `.git`.
    fn is_top_of_git_dir(&self, path: &str) -> bool {
        self.git_dirs.iter().any(|dir| dir == parent_of(path))
    }

    /// Whether `path` mustn't be created, removed or renamed: it's
    /// read-only, or it's a directory above something a rule covers.
    #[must_use]
    pub fn fixed(&self, path: &str) -> bool {
        // npm has to move and remove a package with a folder like `.vscode`.
        let above_built_in = self.built_in.parents.is_match(path) && !in_node_modules(path);
        let above_yours = self.hide.parents.is_match(path) || self.read_only.parents.is_match(path);
        self.read_only(path) || above_built_in || above_yours
    }
}

/// What the filter process needs, sent to it as JSON on stdin.
#[derive(Debug, Serialize, Deserialize)]
pub struct FilterConfig {
    /// The mounted directory on the host.
    pub source: PathBuf,
    /// The directory on the host that `hide`, `read_only` and `git_dirs` are
    /// relative to, see [`base_and_root`]. It's `source` or one above it.
    pub base: PathBuf,
    /// Where the filtered view is mounted, for libkrun to share.
    pub mountpoint: PathBuf,
    pub hide: Vec<String>,
    pub read_only: Vec<String>,
    /// The git directories in the mount, relative to `base`.
    pub git_dirs: Vec<String>,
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
    let rules = Rules::new(&config.hide, &config.read_only, &config.git_dirs)?;
    let root = config.source.strip_prefix(&config.base);
    let root = root.map_err(|e| e.to_string())?;
    let audit_log = match &config.audit_log {
        Some(path) => Some(
            crate::audit::open(path)
                .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?,
        ),
        None => None,
    };
    // `/proc` leads to the open directory, even if the guest of another session
    // puts a link in its place. The dot makes the library follow that link.
    let source = crate::links::open_without_links(&config.source)
        .map_err(|e| format!("cannot open {}: {e}", config.source.display()))?;
    let passthrough: PassthroughFs = PassthroughFs::new(Config {
        root_dir: format!("/proc/self/fd/{}/.", source.as_raw_fd()),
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
        config.base.clone(),
        root.to_string_lossy().into_owned(),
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
    /// The directory on the host that the rules' paths start at.
    base: PathBuf,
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
    /// below `base`, logging refusals to `audit_log`.
    pub fn new(inner: F, rules: Rules, base: PathBuf, root: String, audit_log: AuditLog) -> Self {
        let known = HashMap::from([(
            ROOT_ID,
            Known {
                path: root,
                lookups: 1,
            },
        )]);
        Self {
            inner,
            rules,
            base,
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

    /// Refuse a symlink at `path` to `target` that's in a git directory or leads
    /// into one. Git makes none of them. Host git would write through the first
    /// kind, and the guest can build a repository in a folder like `.git/refs/x`,
    /// which git would use if you follow the second kind.
    fn check_symlink(&self, path: &str, target: &CStr) -> io::Result<()> {
        let in_git = self.rules.git_writes(path) || self.rules.is_top_of_git_dir(path);
        if in_git || self.leads_into_git(path, target) {
            self.report(path, "symlink", "git_dir");
            return Err(err(libc::EACCES));
        }
        Ok(())
    }

    fn leads_into_git(&self, path: &str, target: &CStr) -> bool {
        let target = Path::new(OsStr::from_bytes(target.to_bytes()));
        let place = link_target(&self.base.join(path), target);
        if crate::git::in_git_dir(&place) {
            return true;
        }
        // A git directory with another name.
        let Ok(inside) = place.strip_prefix(&self.base) else {
            return false;
        };
        let inside = inside.to_string_lossy();
        self.rules.git_writes(&inside) || self.rules.is_git_dir(&inside)
    }
}

/// Where a symlink at the absolute `path` to `target` leads, going by the text
/// of both.
fn link_target(path: &Path, target: &Path) -> PathBuf {
    let mut place = path.to_path_buf();
    place.pop();
    for part in target.components() {
        match part {
            Component::ParentDir => {
                place.pop();
            }
            // An absolute target starts over.
            Component::RootDir | Component::Normal(_) => place.push(part),
            Component::CurDir | Component::Prefix(_) => {}
        }
    }
    place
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
        // Whatever git writes has to have been made in its directory, so a link
        // or another name for a project file can't take a path host git writes,
        // like `COMMIT_EDITMSG`. And it has to stay there, since a folder like
        // `refs/remotes/origin` brings a `HEAD` with it.
        let (from_git, to_git) = (self.rules.git_writes(&old), self.rules.git_writes(&new));
        if from_git != to_git {
            let git_path = if from_git { &old } else { &new };
            self.report(git_path, "rename", "read_only");
            return Err(err(libc::EACCES));
        }
        // A directory with settings of a package would become one of the
        // project's. For this error, `mv` copies it instead, file by file. In a
        // git directory, `node_modules` is only the name of a branch.
        if !from_git && in_node_modules(&old) != in_node_modules(&new) {
            return Err(err(libc::EXDEV));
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
        Rules::new(&hide, &read_only, &[]).unwrap()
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
    fn a_link_leads_where_its_text_says() {
        for (target, place) in [
            ("b.toml", "/home/you/app/config/b.toml"),
            ("./../docs//b.md", "/home/you/app/docs/b.md"),
            ("../../app/.git", "/home/you/app/.git"),
            ("/home/you/app/.git", "/home/you/app/.git"),
            ("../../../../../../etc", "/etc"),
        ] {
            assert_eq!(
                link_target(Path::new("/home/you/app/config/link"), Path::new(target)),
                Path::new(place),
                "{target}"
            );
        }
    }

    #[test]
    fn builtin_patterns_match_at_any_depth() {
        for pattern in BUILT_IN {
            assert!(base_glob(pattern).starts_with("**/"), "{pattern}");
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
        let rules = rules(&[], &["**/.claude/settings*.json", "/ci/hooks"]);
        assert!(rules.read_only(".claude/settings.local.json"));
        assert!(rules.read_only("app/.claude/settings.json"));
        assert!(rules.read_only("ci/hooks/pre-commit"));
        for path in [".claude", "app/.claude", "ci"] {
            assert!(rules.fixed(path) && !rules.read_only(path), "{path}");
        }
        assert!(!rules.fixed(".claude/commands"));
        assert!(!rules.fixed("app"));
    }

    #[test]
    fn builtin_list_covers_what_the_host_runs() {
        let rules = rules(&[], &[]);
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
            ".git/config.lock",
            ".git/file-of-another-tool",
            "vendor/lib/.git/objects/info/alternates",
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
            ".git/rebase-merge/git-rebase-todo",
            ".git/sequencer/todo",
            "vendor/x/.git/refs/heads/main",
            ".claude/commands/x.md",
        ] {
            assert!(!rules.fixed(path), "{path}");
        }
    }

    /// Packages ship files like these, and npm writes, moves and removes them.
    #[test]
    fn redans_own_list_doesnt_count_in_node_modules() {
        let rules = rules(&[], &["*.lock"]);
        for path in [
            "node_modules/x/.claude",
            "node_modules/x/.claude/settings.json",
            "web/node_modules/@a/b/.vscode/settings.json",
        ] {
            assert!(!rules.fixed(path), "{path}");
        }
        for path in [
            "node_modules/x/.git",
            "node_modules/x/HEAD",
            "node_modules/x/.git/objects/info/alternates",
            "node_modules/x/y.lock",
            "my_node_modules/.mcp.json",
            ".claude/hooks/node_modules/zod/index.js",
            ".opencode/node_modules/x/index.js",
        ] {
            assert!(rules.read_only(path), "{path}");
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
    fn a_bang_pattern_makes_nothing_writable() {
        let rules = rules(&[], &["/build/", "!/build/cache"]);
        assert!(rules.read_only("build/out.txt"));
        assert!(rules.read_only("build/cache/x"));
        assert!(rules.read_only("build"));
    }

    fn rules_with_git(git_dir: &str, read_only: &[&str]) -> Rules {
        let read_only: Vec<String> = read_only.iter().map(ToString::to_string).collect();
        Rules::new(&[], &read_only, &[git_dir.to_string()]).unwrap()
    }

    #[test]
    fn a_git_directory_can_have_another_name() {
        // An empty path is a mount of a bare repository itself.
        for (git_dir, prefix) in [
            (".bare", ".bare/"),
            ("a/[x].git", "a/[x].git/"),
            ("", ""),
            ("elsewhere", "sub/.git/"),
        ] {
            let rules = rules_with_git(git_dir, &[]);
            for name in [
                "HEAD",
                "HEAD.lock",
                "COMMIT_EDITMSG",
                "refs/remotes/origin/HEAD",
                "logs",
                "logs/HEAD",
                "lfs/objects/x",
            ] {
                let path = format!("{prefix}{name}");
                assert!(rules.git_writes(&path) && !rules.read_only(&path), "{path}");
            }
        }
    }

    /// A worktree can be right inside a bare repository and have any name.
    #[test]
    fn a_worktree_can_be_called_like_a_folder_of_git() {
        let rules = rules_with_git(".bare", &[]);
        for name in ["main", "logs", "lfs", "rr-cache"] {
            let worktree = format!(".bare/{name}");
            for path in [".git", ".envrc", ".vscode/tasks.json"] {
                assert!(
                    rules.read_only(&format!("{worktree}/{path}")),
                    "{worktree}/{path}"
                );
            }
            assert!(
                !rules.read_only(&format!("{worktree}/src/main.rs")),
                "{worktree}"
            );
        }
    }

    /// Only the file counts for git. A folder can hold a checkout of `HEAD`.
    #[test]
    fn a_head_is_read_only_outside_of_git_directories() {
        let rules = rules_with_git(".bare", &[]);
        for path in ["HEAD", "docs/HEAD", ".bare/main/HEAD", "x.git/HEAD"] {
            assert!(rules.read_only(path) && rules.fixed(path), "{path}");
        }
        assert!(!rules.read_only("HEAD.md") && !rules.read_only("postgres/HEAD/src/x.c"));
        // `index.*` is for files.
        assert!(rules_with_git("", &[]).read_only("index.d/HEAD"));
    }

    #[test]
    fn your_rules_can_cover_a_git_directory() {
        for (pattern, path) in [
            (".git", ".git/refs/heads/main"),
            ("vendor/", "vendor/lib/.git/refs/heads/main"),
            (".bare", ".bare/refs/heads/main"),
            ("*bare/", ".bare/refs/heads/main"),
            ("/.bare/refs/heads/main", ".bare/refs/heads/main"),
            ("**/.git/refs/heads/main", "a/.git/refs/heads/main"),
        ] {
            let rules = rules_with_git(".bare", &[pattern]);
            assert!(rules.read_only(path), "{pattern}: {path}");
        }
        // The project itself can be a bare repository.
        let rules = rules_with_git("", &["*"]);
        assert!(rules.read_only("HEAD") && rules.read_only("refs/heads/main"));
    }

    #[test]
    fn your_rules_for_the_project_dont_stop_git() {
        let rules = rules_with_git(".bare", &["docs/", "*.lock"]);
        for path in ["docs/intro.md", "uv.lock", ".bare/main/docs/intro.md"] {
            assert!(rules.read_only(path), "{path}");
        }
        for git_dir in [".git", ".bare"] {
            for path in ["refs/heads/docs/typo", "logs/refs/heads/docs", "index.lock"] {
                assert!(
                    !rules.read_only(&format!("{git_dir}/{path}")),
                    "{git_dir}/{path}"
                );
            }
        }
    }

    #[test]
    fn an_invalid_pattern_is_named_in_the_error() {
        let err = Rules::new(&["[".into()], &[], &[]).err().unwrap();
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
