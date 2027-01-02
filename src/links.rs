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
/// The guest can make links in `dirs`, and a later session would follow them.
///
/// # Errors
///
/// Returns a message if a link in one of `dirs` leads out of it.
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
        for dir in dirs {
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
        let next = Path::new("/proc/self/fd")
            .join(dir.as_raw_fd().to_string())
            .join(name);
        dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(next)?;
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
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
}
