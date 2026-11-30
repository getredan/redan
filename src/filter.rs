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

/// Paths the host runs or reads as configuration without asking, so a
/// hijacked agent could plant code there that runs as you. They're read-only
/// in every session.
pub const BUILTIN_READ_ONLY: &[&str] = &[
    "/.git/hooks",
    "/.git/config",
    "/.git/modules/**/hooks",
    "/.git/modules/**/config",
    ".envrc",
    "**/.vscode/tasks.json",
    "**/.vscode/settings.json",
    "**/.claude/settings*.json",
    ".mcp.json",
    ".codex/",
    ".opencode/",
    ".pi/",
    "redan.toml",
    ".pre-commit-config.yaml",
    ".husky/",
    "mise.toml",
    "mise.*.toml",
    ".mise.toml",
    ".mise.*.toml",
    "**/.config/mise/",
];

/// Hide and read-only rules, as gitignore-style patterns relative to the
/// share's root.
///
/// A pattern without a `/`, or with one only at the end, matches at any
/// depth. Any other pattern is anchored at the root, and a leading `/` only
/// makes that explicit. `*` doesn't cross a `/`, `**` does, and a pattern also
/// covers everything below what it matches.
pub struct Rules {
    hide: GlobSet,
    read_only: GlobSet,
    /// The directories above each read-only pattern. Renaming or removing
    /// one would move the protected paths below it away and let the guest
    /// put its own in place.
    read_only_parents: GlobSet,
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

/// A set of `(pattern, glob)` pairs. Errors name the pattern as you wrote it.
fn glob_set<'a>(globs: impl IntoIterator<Item = (&'a str, String)>) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for (pattern, glob) in globs {
        builder.add(
            GlobBuilder::new(&glob)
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

impl Rules {
    /// Rules for `hide` and `read_only` patterns.
    ///
    /// # Errors
    ///
    /// Returns a message naming the pattern if one isn't a valid glob.
    pub fn new(hide: &[String], read_only: &[String]) -> Result<Self, String> {
        let parents = read_only.iter().flat_map(|pattern| {
            let base = base_glob(pattern);
            let parts: Vec<&str> = base.split('/').collect();
            (1..parts.len())
                .map(|n| parts[..n].join("/"))
                .filter(|parent| parent != "**")
                .map(|parent| (pattern.as_str(), parent))
                .collect::<Vec<_>>()
        });
        Ok(Self {
            hide: glob_set(hide.iter().flat_map(|p| with_children(p)))?,
            read_only: glob_set(read_only.iter().flat_map(|p| with_children(p)))?,
            read_only_parents: glob_set(parents)?,
        })
    }

    /// Whether `path`, relative to the root, is hidden.
    #[must_use]
    pub fn hidden(&self, path: &str) -> bool {
        self.hide.is_match(path)
    }

    /// Whether `path`, relative to the root, is read-only.
    #[must_use]
    pub fn read_only(&self, path: &str) -> bool {
        self.read_only.is_match(path)
    }

    /// Whether `path` mustn't be created, removed or renamed: it's
    /// read-only, or it's a directory above something read-only.
    #[must_use]
    pub fn fixed(&self, path: &str) -> bool {
        self.read_only(path) || self.read_only_parents.is_match(path)
    }
}

/// What the filter process needs, sent to it as JSON on stdin.
#[derive(Debug, Serialize, Deserialize)]
pub struct FilterConfig {
    /// The project directory on the host.
    pub source: PathBuf,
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
    let server = Arc::new(Server::new(Filter::new(passthrough, rules, audit_log)));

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

/// A path the kernel knows an inode by, and how many lookups it holds on it.
struct Known {
    path: String,
    lookups: u64,
}

/// Applies [`Rules`] in front of another FUSE filesystem.
pub struct Filter<F> {
    inner: F,
    rules: Rules,
    /// Inode to path, relative to the root (`""` for the root).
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
    /// Apply `rules` in front of `inner`, logging refusals to `audit_log`.
    pub fn new(inner: F, rules: Rules, audit_log: AuditLog) -> Self {
        let known = HashMap::from([(
            ROOT_ID,
            Known {
                path: String::new(),
                lookups: 1,
            },
        )]);
        Self {
            inner,
            rules,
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
        self.known
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(inode)
            .and_modify(|known| {
                known.path.clone_from(&path);
                known.lookups += 1;
            })
            .or_insert(Known { path, lookups: 1 });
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
        let first = self
            .reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_string());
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

    /// Refuse to create `path` as a directory. Creating a directory above a
    /// read-only path is fine, since what goes in it stays read-only.
    fn check_mkdir(&self, path: &str) -> io::Result<()> {
        if self.rules.hidden(path) || self.rules.read_only(path) {
            return self.check_write(path, "mkdir");
        }
        Ok(())
    }

    fn rename_known(&self, old: &str, new: &str) {
        let prefix = format!("{old}/");
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        for entry in known.values_mut() {
            if entry.path == old {
                entry.path = new.to_string();
            } else if let Some(rest) = entry.path.strip_prefix(&prefix) {
                entry.path = format!("{new}/{rest}");
            }
        }
    }

    fn join(dir: &str, name: &[u8]) -> String {
        let name = String::from_utf8_lossy(name);
        if dir.is_empty() {
            name.into_owned()
        } else {
            format!("{dir}/{name}")
        }
    }
}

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
        self.check_write(&self.path(inode)?, "setattr")?;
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
        self.check_mkdir(&path)?;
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
        self.inner
            .rename(ctx, olddir, oldname, newdir, newname, flags)?;
        self.rename_known(&old, &new);
        Ok(())
    }

    fn link(&self, ctx: &Context, inode: u64, newparent: u64, newname: &CStr) -> io::Result<Entry> {
        self.check_write(&self.path(inode)?, "link")?;
        let path = self.child(newparent, newname)?;
        self.check_write(&path, "link")?;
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
        self.check_write(&self.path(inode)?, "setxattr")?;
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
        self.check_write(&self.path(inode)?, "removexattr")?;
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
                if self.rules.hidden(&Self::join(&dir, entry.name)) {
                    Ok(1)
                } else {
                    add_entry(entry)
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
                let path = Self::join(&dir, dir_entry.name);
                if !dot && self.rules.hidden(&path) {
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
}

/// Whether `mountpoint` is still served by a filter, as far as the mount
/// table says.
#[must_use]
pub fn is_mounted(mountpoint: &Path) -> bool {
    std::fs::read_to_string("/proc/self/mounts").is_ok_and(|mounts| {
        mounts
            .lines()
            .filter_map(|line| line.split(' ').nth(1))
            .any(|mounted| Path::new(mounted) == mountpoint)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(hide: &[&str], read_only: &[&str]) -> Rules {
        let owned =
            |patterns: &[&str]| patterns.iter().map(ToString::to_string).collect::<Vec<_>>();
        Rules::new(&owned(hide), &owned(read_only)).unwrap()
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
        let builtin: Vec<String> = BUILTIN_READ_ONLY.iter().map(ToString::to_string).collect();
        let rules = Rules::new(&[], &builtin).unwrap();
        for path in [
            ".git/hooks/pre-commit",
            ".git/config",
            ".git/modules/vendor/lib/hooks/post-checkout",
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
            ".git/objects/ab/cdef",
            ".claude/commands/x.md",
        ] {
            assert!(!rules.fixed(path), "{path}");
        }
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
