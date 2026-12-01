//! The project a session mounts under an admin policy.
//!
//! That's the git toplevel of the directory you start in, with its remotes,
//! checked for the shapes an admin can't reason about: your home as a repo,
//! worktrees, several checkouts in one mount.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A git checkout redan can mount as a whole.
#[derive(Debug)]
pub struct Project {
    /// The checkout's toplevel, canonical.
    pub toplevel: PathBuf,
    /// Every remote's URL as `host/path`, lowercase, without a user, port
    /// or trailing `.git`.
    pub remotes: Vec<String>,
}

/// Run host git in `dir` with `args`. `core.fsmonitor` is off, since a
/// repo's config could otherwise make git run a program.
fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    String::from_utf8(output.stdout).map_err(|_| "git printed something that isn't UTF-8".into())
}

/// The checkout that `cwd` is in.
///
/// # Errors
///
/// Returns a message saying why the checkout can't be mounted: `cwd` isn't
/// in one, its toplevel is `home` or `/`, it's a worktree, a remote URL
/// can't be read, or it holds another checkout that isn't a submodule.
pub fn find(cwd: &Path, home: Option<&Path>) -> Result<Project, String> {
    let toplevel = git(cwd, &["rev-parse", "--show-toplevel"])
        .map_err(|_| format!("{} isn't in a git repository", cwd.display()))?;
    let toplevel = std::fs::canonicalize(toplevel.trim())
        .map_err(|e| format!("cannot resolve the repository root: {e}"))?;
    let home = home.and_then(|home| std::fs::canonicalize(home).ok());
    if toplevel == Path::new("/") || Some(&toplevel) == home.as_ref() {
        return Err(format!(
            "the repository root is {}, which would mount far more than a project",
            toplevel.display()
        ));
    }
    if toplevel.join(".git").is_file() {
        return Err(format!(
            "{} is a git worktree or a submodule, whose git directory is outside it. \
             Work in a fresh clone instead",
            toplevel.display()
        ));
    }
    let remotes = git(&toplevel, &["config", "--get-regexp", r"^remote\..*\.url$"])
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once(' ').map(|(_, url)| url.trim()))
        .map(|url| {
            normalize_remote(url).ok_or_else(|| format!("can't read the remote URL {url:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(nested) = nested_checkout(&toplevel)? {
        return Err(format!(
            "{} holds another checkout at {}, which isn't a submodule. Start redan in one \
             of them",
            toplevel.display(),
            nested.display()
        ));
    }
    Ok(Project { toplevel, remotes })
}

/// The first `.git` below `toplevel` that isn't its own or a submodule's.
fn nested_checkout(toplevel: &Path) -> Result<Option<PathBuf>, String> {
    let submodules: Vec<PathBuf> = if toplevel.join(".gitmodules").is_file() {
        git(
            toplevel,
            &[
                "config",
                "--file",
                ".gitmodules",
                "--get-regexp",
                r"\.path$",
            ],
        )
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            line.split_once(' ')
                .map(|(_, path)| toplevel.join(path.trim()))
        })
        .collect()
    } else {
        Vec::new()
    };
    let mut walk = walkdir::WalkDir::new(toplevel).min_depth(1).into_iter();
    while let Some(entry) = walk.next() {
        let entry = entry.map_err(|e| format!("cannot walk {}: {e}", toplevel.display()))?;
        if entry.file_name() != ".git" {
            continue;
        }
        if entry.file_type().is_dir() {
            walk.skip_current_dir();
        }
        let checkout = entry.path().parent().unwrap_or(toplevel);
        if checkout != toplevel && !submodules.iter().any(|path| path == checkout) {
            return Ok(Some(checkout.to_path_buf()));
        }
    }
    Ok(None)
}

/// A remote URL as `host/path`, lowercase, without scheme, user, port or a
/// trailing `.git`. `None` for anything that isn't an `ssh`, `https`,
/// `http` or `git` URL or the `user@host:path` form, like a local path.
#[must_use]
pub fn normalize_remote(url: &str) -> Option<String> {
    let (host, path) = ["ssh://", "https://", "http://", "git://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
        .map_or_else(
            || {
                // user@host:path, as git reads it: anything with a colon
                // before the first slash. A local path has no colon there.
                let (authority, path) = url.split_once(':')?;
                let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
                (!path.starts_with("//")).then_some((host, path))
            },
            |rest| {
                let (authority, path) = rest.split_once('/')?;
                let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
                let host = host.split(':').next()?;
                Some((host, path))
            },
        )?;
    if !crate::proxy::is_hostname(host) {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path
        .strip_suffix(".git")
        .unwrap_or(path)
        .trim_end_matches('/');
    if path.is_empty() || path.split('/').any(|part| part.is_empty() || part == "..") {
        return None;
    }
    Some(format!("{host}/{path}").to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_remote_reads_every_url_form() {
        for (url, want) in [
            (
                "https://github.com/getredan/redan.git",
                "github.com/getredan/redan",
            ),
            (
                "https://x-access-token:t@GitHub.com/getredan/Redan",
                "github.com/getredan/redan",
            ),
            (
                "ssh://git@git.example.com:2222/group/repo.git",
                "git.example.com/group/repo",
            ),
            (
                "git@git.example.com:group/sub/repo.git",
                "git.example.com/group/sub/repo",
            ),
            ("git://git.example.com/repo/", "git.example.com/repo"),
        ] {
            assert_eq!(normalize_remote(url).as_deref(), Some(want), "{url}");
        }
    }

    #[test]
    fn normalize_remote_refuses_what_it_cannot_read() {
        for url in [
            "/srv/git/repo.git",
            "../other",
            "file:///srv/git/repo",
            "https://*/repo.git",
            "https://github.com/",
            "git@host:a/../b",
        ] {
            assert_eq!(normalize_remote(url), None, "{url}");
        }
    }

    fn git_init(dir: &Path) {
        let status = Command::new("git")
            .args(["init", "-q"])
            .arg(dir)
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn find_returns_the_toplevel_of_a_subdirectory() {
        let repo = tempfile::tempdir().unwrap();
        git_init(repo.path());
        std::fs::create_dir(repo.path().join("src")).unwrap();

        let project = find(&repo.path().join("src"), None).unwrap();

        assert_eq!(
            project.toplevel,
            std::fs::canonicalize(repo.path()).unwrap()
        );
    }

    #[test]
    fn find_refuses_your_home_and_nested_checkouts() {
        let home = tempfile::tempdir().unwrap();
        git_init(home.path());
        let err = find(home.path(), Some(home.path())).unwrap_err();
        assert!(err.contains("would mount far more than a project"), "{err}");

        git_init(&home.path().join("work/other"));
        let err = find(home.path(), None).unwrap_err();
        assert!(err.contains("holds another checkout at"), "{err}");
    }

    #[test]
    fn find_refuses_a_remote_it_cannot_read() {
        let repo = tempfile::tempdir().unwrap();
        git_init(repo.path());
        let status = Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["remote", "add", "origin", "/srv/git/secret.git"])
            .status()
            .unwrap();
        assert!(status.success());

        let err = find(repo.path(), None).unwrap_err();

        assert!(
            err.contains("can't read the remote URL \"/srv/git/secret.git\""),
            "{err}"
        );
    }
}
