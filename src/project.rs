//! The project a session mounts under an admin policy.
//!
//! That's the git toplevel of the directory you start in, with its remotes,
//! checked for the shapes an admin can't reason about: your home as a repo,
//! worktrees, several checkouts in one mount.

use std::path::{Path, PathBuf};

use crate::git;

/// A git checkout redan can mount as a whole.
#[derive(Debug)]
pub struct Project {
    /// The checkout's toplevel, canonical.
    pub toplevel: PathBuf,
    /// Every remote's URL as `host/path`, lowercase, without a user, port
    /// or trailing `.git`.
    pub remotes: Vec<String>,
}

/// The checkout that `cwd` is in.
///
/// # Errors
///
/// Returns a message saying why the checkout can't be mounted: `cwd` isn't
/// in one, its toplevel is `home` or `/`, it's a worktree, a remote URL
/// can't be read, or it holds another checkout that isn't a submodule.
pub fn find(cwd: &Path, home: Option<&Path>) -> Result<Project, String> {
    let toplevel =
        git::toplevel(cwd).map_err(|_| format!("{} isn't in a git repository", cwd.display()))?;
    let toplevel = std::fs::canonicalize(&toplevel)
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
    let mut remotes = remotes_of(&toplevel)?;
    let nested = nested_checkouts(&toplevel)?;
    if let Some(unlisted) = nested.unlisted {
        return Err(format!(
            "{} holds another checkout at {}, which isn't a submodule. Start redan in one \
             of them",
            toplevel.display(),
            unlisted.display()
        ));
    }
    // A listed submodule's checkout can be anything that has a `.git`,
    // whatever URL `.gitmodules` gives it, so its own remotes count too.
    for submodule in &nested.submodules {
        remotes.extend(remotes_of(submodule)?);
    }
    remotes.sort();
    remotes.dedup();
    Ok(Project { toplevel, remotes })
}

/// The remotes of the checkout at `dir`, normalized.
fn remotes_of(dir: &Path) -> Result<Vec<String>, String> {
    let mut remotes = Vec::new();
    let mut urls = remote_urls(dir)?;
    urls.extend(submodule_urls(dir));
    for url in urls {
        let Some(remote) = normalize_remote(&url) else {
            // The URL can hold a token, so the message names the checkout.
            return Err(format!(
                "can't read a remote URL of {}, see `git -C {0} remote -v`",
                dir.display()
            ));
        };
        remotes.push(remote);
    }
    Ok(remotes)
}

/// Every URL git would fetch from or push to for `toplevel`.
///
/// That's each remote's fetch and push URLs as `git remote get-url` expands
/// them, so an `insteadOf` shortcut can't hide the real host.
///
/// # Errors
///
/// Returns git's message when `toplevel` isn't in a repository or git can't
/// run.
pub fn remote_urls(toplevel: &Path) -> Result<Vec<String>, String> {
    let mut urls = Vec::new();
    for remote in git::text(toplevel, &["remote"])?.lines() {
        for push in [false, true] {
            let mut args = vec!["remote", "get-url", "--all"];
            if push {
                args.push("--push");
            }
            args.push(remote);
            urls.extend(git::text(toplevel, &args)?.lines().map(str::to_string));
        }
    }
    Ok(urls)
}

/// The URL of every submodule of `toplevel` that's been initialized, whose
/// files are in the checkout. Git takes it from the repo's `.gitmodules`.
fn submodule_urls(toplevel: &Path) -> Vec<String> {
    let submodules = git::text(
        toplevel,
        &["config", "--local", "--get-regexp", r"^submodule\..*\.url$"],
    )
    .unwrap_or_default();
    let mut urls = Vec::new();
    for line in submodules.lines() {
        if let Some((_, url)) = line.split_once(' ') {
            urls.push(url.trim().to_string());
        }
    }
    urls
}

/// The other checkouts under a toplevel.
struct Nested {
    /// The first one `.gitmodules` doesn't list, which redan refuses.
    unlisted: Option<PathBuf>,
    /// The ones `.gitmodules` lists.
    submodules: Vec<PathBuf>,
}

/// Every `.git` below `toplevel` other than its own, sorted by whether
/// `.gitmodules` lists it.
fn nested_checkouts(toplevel: &Path) -> Result<Nested, String> {
    let mut submodules = Vec::new();
    if toplevel.join(".gitmodules").is_file() {
        let listed = git::text(
            toplevel,
            &[
                "config",
                "--file",
                ".gitmodules",
                "--get-regexp",
                r"\.path$",
            ],
        )
        .unwrap_or_default();
        for line in listed.lines() {
            if let Some((_, path)) = line.split_once(' ') {
                submodules.push(toplevel.join(path.trim()));
            }
        }
    }
    let mut found = Vec::new();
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
        if checkout == toplevel {
            continue;
        }
        if !submodules.iter().any(|path| path == checkout) {
            return Ok(Nested {
                unlisted: Some(checkout.to_path_buf()),
                submodules: found,
            });
        }
        found.push(checkout.to_path_buf());
    }
    Ok(Nested {
        unlisted: None,
        submodules: found,
    })
}

/// A remote URL as `host/path`, lowercase, without scheme, user, port or a
/// trailing `.git`. `None` for anything that isn't an `ssh`, `https`,
/// `http` or `git` URL or the `user@host:path` form, like a local path.
#[must_use]
pub fn normalize_remote(url: &str) -> Option<String> {
    let after_scheme = ["ssh://", "https://", "http://", "git://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme));
    let (host, path) = if let Some(rest) = after_scheme {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        let host = host.split(':').next()?;
        (host, path)
    } else {
        // user@host:path, as git reads it: anything with a colon
        // before the first slash. A local path has no colon there.
        let (authority, path) = url.split_once(':')?;
        if path.starts_with("//") {
            return None;
        }
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        (host, path)
    };
    // The allowlist refuses IP addresses, but a remote can name its server by
    // one, and a protected pattern can too.
    if !crate::host::is_name(host) && host.parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path
        .strip_suffix(".git")
        .unwrap_or(path)
        .trim_end_matches('/');
    // A `.` segment or a percent escape could name a protected path that the
    // pattern doesn't see, depending on how the server reads it.
    if path.is_empty()
        || path.contains('%')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(format!("{host}/{path}").to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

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
            ("ssh://git@10.0.0.5/group/repo.git", "10.0.0.5/group/repo"),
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
            "https://git.example.com/finance/./secret.git",
            "https://git.example.com/fin%61nce/secret.git",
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

    fn git_config(dir: &Path, key: &str, value: &str) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["config", key, value])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn find_sees_remotes_through_insteadof_push_urls_and_submodules() {
        let repo = tempfile::tempdir().unwrap();
        git_init(repo.path());
        git_config(repo.path(), "url.git@git.example.com:.insteadOf", "ex:");
        git_config(repo.path(), "remote.origin.url", "ex:finance/secret.git");
        git_config(
            repo.path(),
            "remote.origin.pushurl",
            "https://git.example.com/finance/push.git",
        );
        git_config(
            repo.path(),
            "submodule.lib.url",
            "https://git.example.com/finance/lib.git",
        );

        let project = find(repo.path(), None).unwrap();

        for remote in [
            "git.example.com/finance/secret",
            "git.example.com/finance/push",
            "git.example.com/finance/lib",
        ] {
            assert!(
                project.remotes.contains(&remote.to_string()),
                "{remote} in {:?}",
                project.remotes
            );
        }
    }

    /// A clone of a protected repo with an entry in `.gitmodules` passes as
    /// a submodule, so its own remotes have to be read, not only the URL
    /// `.gitmodules` claims.
    #[test]
    fn find_reads_the_remotes_of_a_checkout_listed_as_a_submodule() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("top");
        let nested = top.join("vendor/ledger");
        git_init(&top);
        git_init(&nested);
        git_config(
            &nested,
            "remote.origin.url",
            "https://git.example.com/finance/ledger.git",
        );
        std::fs::write(
            top.join(".gitmodules"),
            "[submodule \"ledger\"]\n\tpath = vendor/ledger\n\turl = https://example.com/docs.git\n",
        )
        .unwrap();

        let project = find(&top, None).unwrap();

        assert!(
            project
                .remotes
                .contains(&"git.example.com/finance/ledger".to_string()),
            "{:?}",
            project.remotes
        );
    }

    /// Listing one checkout in `.gitmodules` doesn't let another one in.
    #[test]
    fn find_refuses_a_checkout_missing_from_gitmodules() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().join("top");
        git_init(&top);
        git_init(&top.join("vendor/ledger"));
        git_init(&top.join("work/other"));
        std::fs::write(
            top.join(".gitmodules"),
            "[submodule \"ledger\"]\n\tpath = vendor/ledger\n\turl = https://example.com/ledger.git\n",
        )
        .unwrap();

        let err = find(&top, None).unwrap_err();

        assert!(err.contains("holds another checkout at"), "{err}");
        assert!(err.contains("work/other"), "{err}");
    }

    #[test]
    fn find_refuses_a_remote_it_cannot_read_without_printing_it() {
        for url in [
            "/srv/git/secret.git",
            "https://x-access-token:SECRET@git.example.com/finance%2Fledger.git",
        ] {
            let repo = tempfile::tempdir().unwrap();
            git_init(repo.path());
            git_config(repo.path(), "remote.origin.url", url);

            let err = find(repo.path(), None).unwrap_err();

            assert!(err.contains("can't read a remote URL of"), "{err}");
            assert!(!err.contains("secret") && !err.contains("SECRET"), "{err}");
        }
    }
}
