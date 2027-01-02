//! Symlinks on the host: which ones are on the way to a path.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};

/// How many links the kernel follows before it gives up on a path.
const MAX_LINKS: usize = 40;

/// Every link on the way to the absolute `path`, and the place it leads to in
/// the end, which doesn't have to exist. None of them goes through a link.
///
/// If the way goes through a directory and back out, that's in there too, like
/// `web/..`, since it leads somewhere else once `web` is a link.
#[must_use]
pub fn links_and_target(path: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut links = 0;
    let mut place = PathBuf::from("/");
    let mut rest = path.to_path_buf();
    loop {
        let mut parts = rest.components();
        let Some(part) = parts.next() else {
            break;
        };
        let after = parts.as_path().to_path_buf();
        match part {
            Component::RootDir => place = PathBuf::from("/"),
            Component::ParentDir => {
                found.push(place.join(".."));
                place.pop();
            }
            Component::Normal(name) => {
                let next = place.join(name);
                if links < MAX_LINKS
                    && let Ok(target) = std::fs::read_link(&next)
                {
                    links += 1;
                    found.push(next);
                    rest = target.join(after);
                    continue;
                }
                place = next;
            }
            Component::CurDir | Component::Prefix(_) => {}
        }
        rest = after;
    }
    found.push(place);
    found
}

/// The place `path` leads to, without a link on the way. It doesn't have to exist.
///
/// The guest can make links in `dirs`, and a later session would follow them. The
/// same goes for any git checkout, since an earlier session could have used it.
///
/// # Errors
///
/// Returns a message if a link in one of `dirs` or in a checkout leads out of it.
pub fn resolve(path: &Path, dirs: &[PathBuf]) -> Result<PathBuf, String> {
    let absolute =
        std::path::absolute(path).map_err(|e| format!("cannot resolve {}: {e}", path.display()))?;
    let mut places = links_and_target(&absolute);
    let target = places.pop().unwrap_or(absolute);
    for place in places {
        // Steps like `web/..` are in there too, but they aren't links.
        if place.ends_with("..") {
            continue;
        }
        let mut guest_dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        for dir in place.ancestors().skip(1) {
            if dir.join(".git").exists() {
                guest_dirs.push(dir);
            }
        }
        for dir in guest_dirs {
            if place.starts_with(dir) && !target.starts_with(dir) {
                return Err(format!(
                    "{path} leads out of {dir}, to {target}. If that's what you want, use \
                     {target} instead.",
                    path = path.display(),
                    dir = dir.display(),
                    target = target.display()
                ));
            }
        }
    }
    Ok(target)
}

/// Open the directory at the absolute `path`, and refuse a link anywhere on the
/// way.
///
/// # Errors
///
/// Returns the I/O error if a part of `path` is a link or isn't a directory.
pub fn open_without_links(path: &Path) -> std::io::Result<File> {
    let mut dir = File::open("/")?;
    for name in path.components().skip(1) {
        // `O_NOFOLLOW` only counts for the last name in a path, so this opens one
        // at a time, starting at the directory before it.
        dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path_in(&dir, name.as_ref()))?;
    }
    Ok(dir)
}

/// The path of `name` in the open directory `dir`, wherever that is by now.
fn path_in(dir: &File, name: &Path) -> PathBuf {
    Path::new("/proc/self/fd")
        .join(dir.as_raw_fd().to_string())
        .join(name)
}

/// Open the file at the absolute `path` for appending, create it if needed, and
/// refuse a link anywhere on the way.
fn append_without_links(path: &Path) -> std::io::Result<File> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(std::io::ErrorKind::IsADirectory.into());
    };
    let dir = open_without_links(parent)?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path_in(&dir, name.as_ref()))
}

/// Open the file that `path` leads to for appending, and create it if needed.
///
/// # Errors
///
/// Returns a message if [`resolve`] refuses `path`, or if the file can't be opened.
pub fn open_to_append(path: &Path, dirs: &[PathBuf]) -> Result<File, String> {
    let target = resolve(path, dirs)?;
    // `/dev/stderr` can lead to a pipe, which only has a link in `/proc`.
    let opened = if target.starts_with("/proc") {
        OpenOptions::new().append(true).open(path)
    } else {
        append_without_links(&target)
    };
    opened.map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn only_a_link_the_guest_can_make_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let guest_dirs = [dir.join("app"), dir.join("shared")];
        for name in ["app/docs", "shared", "lib"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        symlink("../lib", dir.join("app/out")).unwrap();
        symlink("../lib", dir.join("shared/out")).unwrap();
        symlink("../missing", dir.join("app/dangling")).unwrap();
        symlink("docs", dir.join("app/inside")).unwrap();
        symlink("app", dir.join("link-to-app")).unwrap();

        for path in [
            "app/out",
            "app/out/new",
            "app/dangling",
            "shared/out",
            "link-to-app/out",
        ] {
            let refused = resolve(&dir.join(path), &guest_dirs).unwrap_err();
            assert!(refused.contains("leads out of"), "{refused}");
        }
        for (path, target) in [
            ("app/docs", "app/docs"),
            ("app/inside", "app/docs"),
            ("app/new", "app/new"),
            ("app/../lib", "lib"),
            ("link-to-app/docs", "app/docs"),
        ] {
            assert_eq!(
                resolve(&dir.join(path), &guest_dirs),
                Ok(dir.join(target)),
                "{path}"
            );
        }
    }

    /// The guest of an earlier session could have made it, even if this session
    /// doesn't use the checkout.
    #[test]
    fn a_link_out_of_a_checkout_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        for name in ["repo/.git", "repo/docs", "plain", "lib"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        symlink("../lib", dir.join("repo/out")).unwrap();
        symlink("docs", dir.join("repo/inside")).unwrap();
        symlink("../lib", dir.join("plain/out")).unwrap();

        let refused = resolve(&dir.join("repo/out"), &[]).unwrap_err();
        assert!(refused.contains("leads out of"), "{refused}");
        assert_eq!(
            resolve(&dir.join("repo/inside"), &[]),
            Ok(dir.join("repo/docs"))
        );
        assert_eq!(resolve(&dir.join("plain/out"), &[]), Ok(dir.join("lib")));
    }

    #[test]
    fn a_directory_behind_a_link_isnt_opened() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(dir.join("real/tools")).unwrap();
        symlink("real", dir.join("link")).unwrap();

        assert!(open_without_links(&dir.join("real/tools")).is_ok());
        for path in ["link", "link/tools"] {
            assert!(open_without_links(&dir.join(path)).is_err(), "{path}");
        }
    }

    #[test]
    fn a_file_behind_a_link_isnt_written() {
        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir(dir.join("real")).unwrap();
        symlink("real", dir.join("link")).unwrap();
        symlink("real/other", dir.join("log")).unwrap();

        for path in ["log", "link/other"] {
            assert!(append_without_links(&dir.join(path)).is_err(), "{path}");
        }
        assert!(!dir.join("real/other").exists());

        for text in ["a", "b"] {
            let mut log = append_without_links(&dir.join("real/log")).unwrap();
            log.write_all(text.as_bytes()).unwrap();
        }
        assert_eq!(std::fs::read_to_string(dir.join("real/log")).unwrap(), "ab");
    }

    #[test]
    fn a_pipe_like_stderr_can_be_written() {
        let (mut reader, writer) = std::io::pipe().unwrap();
        let path = format!("/dev/fd/{}", writer.as_raw_fd());

        let mut log = open_to_append(Path::new(&path), &[]).unwrap();
        log.write_all(b"event").unwrap();
        drop((log, writer));

        let mut written = String::new();
        reader.read_to_string(&mut written).unwrap();
        assert_eq!(written, "event");
    }
}
