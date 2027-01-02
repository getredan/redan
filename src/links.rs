//! Symlinks on the host: which ones are on the way to a path.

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

/// Where `path` really is, if a link in `project` leads it out of there. The
/// guest can make such a link. Both paths have to be absolute, and `path` doesn't
/// have to exist.
#[must_use]
pub fn led_out_of(project: &Path, path: &Path) -> Option<PathBuf> {
    let mut places = links_and_target(path);
    let target = places.pop()?;
    // Steps like `web/..` are in there too, but they aren't links.
    let through_project = places
        .iter()
        .any(|place| place.starts_with(project) && !place.ends_with(".."));
    if through_project && !target.starts_with(project) {
        return Some(target);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_link_in_the_project_leads_out_of_it() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let project = dir.join("app");
        std::fs::create_dir_all(project.join("docs")).unwrap();
        std::fs::create_dir(dir.join("lib")).unwrap();
        symlink("../lib", project.join("out")).unwrap();
        symlink("../missing", project.join("dangling")).unwrap();
        symlink("docs", project.join("inside")).unwrap();
        symlink("app", dir.join("link-to-app")).unwrap();

        for (path, target) in [
            ("app/out", Some("lib")),
            ("app/out/new", Some("lib/new")),
            ("app/dangling", Some("missing")),
            ("link-to-app/out", Some("lib")),
            ("app/docs", None),
            ("app/inside", None),
            ("app/new", None),
            ("app/../lib", None),
            ("link-to-app/docs", None),
        ] {
            assert_eq!(
                led_out_of(&project, &dir.join(path)),
                target.map(|target| dir.join(target)),
                "{path}"
            );
        }
    }
}
