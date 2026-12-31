//! Host git: how redan runs it, and which files decide what it runs.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::filter::GIT_DIR_CONFIG;

/// The environment variables host git gets.
///
/// That's enough to find git itself and your global config, whose
/// `insteadOf` rules can be what turns a short remote into the URL a policy
/// protects. A `GIT_DIR`, `GIT_WORK_TREE` or `GIT_CONFIG_*` left in your
/// shell by a script or another tool would show git another repository or
/// config than the checkout's own.
const ENV: &[&str] = &["PATH", "HOME", "XDG_CONFIG_HOME"];

/// Why git gave no answer.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("git isn't installed")]
    NotInstalled,
    #[error("cannot run git: {0}")]
    Run(std::io::Error),
    #[error("{message}")]
    Failed { code: Option<i32>, message: String },
}

/// Host git in `dir`. `core.fsmonitor` is off, since a repo's config could
/// otherwise make git run a program.
fn command(dir: &Path) -> Command {
    let mut command = Command::new("git");
    command.env_clear();
    for var in ENV {
        if let Some(value) = std::env::var_os(var) {
            command.env(var, value);
        }
    }
    command
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .stdin(std::process::Stdio::null());
    command
}

/// What `command` prints.
fn output(command: &mut Command) -> Result<Vec<u8>, Error> {
    let output = command.output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotInstalled,
        _ => Error::Run(e),
    })?;
    if !output.status.success() {
        return Err(Error::Failed {
            code: output.status.code(),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(output.stdout)
}

/// What host git prints for `args` in `dir`, as text.
///
/// # Errors
///
/// Returns git's message if it fails, or one saying that the output isn't
/// UTF-8.
pub(crate) fn text(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = output(command(dir).args(args)).map_err(|e| e.to_string())?;
    String::from_utf8(output).map_err(|_| "git printed something that isn't UTF-8".into())
}

/// The absolute path that `git rev-parse` prints for `option` in `dir`.
pub(crate) fn path(dir: &Path, option: &str) -> Result<PathBuf, Error> {
    let output = output(command(dir).args(["rev-parse", "--path-format=absolute", option]))?;
    let path = output.strip_suffix(b"\n").unwrap_or(&output);
    Ok(PathBuf::from(OsStr::from_bytes(path)))
}

/// The hooks git knows, see <https://git-scm.com/docs/githooks>.
const HOOKS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "proc-receive",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
];

/// The files and directories that decide which programs host git runs when you
/// use it in `dirs`, as absolute paths that don't go through a link.
///
/// Those are git's config files, the hooks and every link on the way to one of
/// them. They don't have to exist, since the guest could create them. Your
/// global config counts outside a repository too. There are none if git isn't
/// installed.
///
/// # Errors
///
/// Returns git's message if it can't read its config.
pub fn protected_paths(dirs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut configs = Vec::new();
    for dir in dirs {
        match read_config(dir) {
            Ok(config) => configs.push(config),
            Err(Error::NotInstalled) => return Ok(Vec::new()),
            Err(e) => {
                return Err(format!(
                    "cannot read git's config for {}: {e}",
                    dir.display()
                ));
            }
        }
    }
    let mut paths = Vec::new();
    for config in &configs {
        for file in &config.files {
            paths.extend(links_and_target(file));
        }
        for git_dir in &config.git_dirs {
            for name in GIT_DIR_CONFIG {
                paths.extend(links_and_target(&git_dir.join(name)));
            }
        }
        for hooks in &config.hooks_paths {
            for path in links_and_target(hooks) {
                // Hooks can be right next to a project's files, and you still
                // want to work on those.
                if !configs.iter().any(|config| config.toplevel == path) {
                    paths.push(path);
                }
            }
            // A hook can be a link to a script somewhere else.
            for hook in HOOKS {
                paths.extend(links_and_target(&hooks.join(hook)));
            }
        }
    }
    Ok(paths)
}

/// Where git finds its config and hooks when you use it in one directory.
struct Config {
    /// The top of the work tree, or the directory itself if it has none.
    toplevel: PathBuf,
    /// Every config file, also ones that don't exist.
    files: Vec<PathBuf>,
    /// The repository's git directory, and the templates for new ones.
    git_dirs: Vec<PathBuf>,
    /// The `hooks` of each git directory, and every `core.hooksPath`, also one
    /// that another file overrides.
    hooks_paths: Vec<PathBuf>,
}

impl Config {
    fn add_git_dir(&mut self, git_dir: PathBuf) {
        self.hooks_paths.push(git_dir.join("hooks"));
        self.git_dirs.push(git_dir);
    }
}

/// How many config files redan reads. Git gives up on files that include each
/// other in a circle, and redan has to as well.
const MAX_CONFIG_FILES: usize = 100;

/// Read every config file git uses in `dir`, and every file they include.
/// That's also the ones behind an `includeIf` that doesn't apply right now, like
/// one for another branch, since the guest can switch to it.
fn read_config(dir: &Path) -> Result<Config, Error> {
    let mut config = Config {
        toplevel: dir.to_path_buf(),
        files: Vec::new(),
        git_dirs: Vec::new(),
        hooks_paths: Vec::new(),
    };
    let mut unread = global_config_files();
    if let Some(git_dir) = git_dir(dir)? {
        config.toplevel = toplevel(dir)?;
        unread.push(git_dir.join("config"));
        unread.push(git_dir.join("config.worktree"));
        config.add_git_dir(git_dir);
    }

    // This finds the system's config, which can be anywhere. With `-z`, git ends
    // each field with a NUL and doesn't quote names. The fields are a setting's
    // file and its name, in turns.
    let list = ["config", "--list", "--show-origin", "--name-only", "-z"];
    let settings = output(command(dir).args(list))?;
    for origin in settings.split(|byte| *byte == 0).step_by(2) {
        if let Some(file) = origin.strip_prefix(b"file:") {
            let file = Path::new(OsStr::from_bytes(file));
            // A relative one is the repository's own config from above.
            if file.is_absolute() {
                unread.push(file.to_path_buf());
            }
        }
    }

    while let Some(file) = unread.pop() {
        if config.files.contains(&file) {
            continue;
        }
        if config.files.len() == MAX_CONFIG_FILES {
            return Err(Error::Failed {
                code: None,
                message: format!("it has more than {MAX_CONFIG_FILES} files"),
            });
        }
        for (name, value) in path_settings(&file)? {
            match name.as_str() {
                "core.hookspath" => config.hooks_paths.push(config.toplevel.join(value)),
                // Git copies it into every repository you create or clone.
                "init.templatedir" => config.add_git_dir(config.toplevel.join(value)),
                // An include is relative to the file it's in.
                _ => unread.push(file.with_file_name(value)),
            }
        }
        config.files.push(file);
    }
    Ok(config)
}

/// The git directory of the repository that `dir` is in, if it's in one. All
/// worktrees of a repository share it.
fn git_dir(dir: &Path) -> Result<Option<PathBuf>, Error> {
    match path(dir, "--git-common-dir") {
        Ok(git_dir) => Ok(Some(git_dir)),
        // With any other message there can be a repository whose config git
        // leaves out, like one that belongs to someone else. The bracket goes on
        // with "or any of the parent directories".
        Err(Error::Failed { message, .. }) if message.contains("not a git repository (or any") => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The top of the work tree for `dir`, which is in a repository.
fn toplevel(dir: &Path) -> Result<PathBuf, Error> {
    match path(dir, "--show-toplevel") {
        // A bare repository has none.
        Err(Error::Failed { message, .. }) if message.contains("must be run in a work tree") => {
            Ok(dir.to_path_buf())
        }
        result => result,
    }
}

/// Where git looks for your global config, and for the system's if your shell
/// says so. Git doesn't mention a file that's missing or empty.
fn global_config_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for var in ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"] {
        if let Some(file) = std::env::var_os(var)
            && let Ok(file) = std::path::absolute(file)
        {
            files.push(file);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        files.push(home.join(".gitconfig"));
        files.push(home.join(".config/git/config"));
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME")
        && let Ok(dir) = std::path::absolute(dir)
    {
        files.push(dir.join("git/config"));
    }
    files
}

/// The settings that name a file or directory, as a pattern for
/// `git config --get-regexp`.
const PATH_SETTINGS: &str =
    r"^(core\.hookspath|init\.templatedir|include\.path|includeif\..*\.path)$";

/// The [`PATH_SETTINGS`] in the config file `file`, as pairs of name and value.
/// None if it doesn't exist.
fn path_settings(file: &Path) -> Result<Vec<(String, PathBuf)>, Error> {
    let mut command = command(Path::new("/"));
    command.args(["config", "--file"]).arg(file);
    command.args(["-z", "--get-regexp", PATH_SETTINGS]);
    let settings = match output(&mut command) {
        Ok(settings) => settings,
        // That's git's exit code for no match.
        Err(Error::Failed { code: Some(1), .. }) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found = Vec::new();
    for setting in settings.split(|byte| *byte == 0) {
        let mut parts = setting.splitn(2, |byte| *byte == b'\n');
        let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        // Git leaves out an optional path that doesn't exist.
        let value = value.strip_prefix(b":(optional)").unwrap_or(value);
        // An empty hooks path turns hooks off, and git refuses an empty include.
        if value.is_empty() {
            continue;
        }
        if let Some(path) = expand(OsStr::from_bytes(value))? {
            found.push((String::from_utf8_lossy(name).into_owned(), path));
        }
    }
    Ok(found)
}

/// A path from git's config with its `~` expanded. `None` if it names a user
/// who doesn't exist, since git can't read that path either.
fn expand(value: &OsStr) -> Result<Option<PathBuf>, Error> {
    let mut setting = OsString::from("redan.path=");
    setting.push(value);
    let mut command = command(Path::new("/"));
    command.arg("-c").arg(setting);
    command.args(["config", "-z", "--type=path", "redan.path"]);
    match output(&mut command) {
        Ok(output) => {
            let path = output.strip_suffix(b"\0").unwrap_or(&output);
            Ok(Some(PathBuf::from(OsStr::from_bytes(path))))
        }
        Err(Error::Failed { message, .. }) if message.contains("failed to expand user dir") => {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// How many links the kernel follows before it gives up on a path.
const MAX_LINKS: usize = 40;

/// Every link on the way to the absolute `path`, and the place it leads to in
/// the end, which doesn't have to exist. None of them goes through a link.
///
/// If the way goes through a directory and back out, that's in there too, like
/// `web/..`, since it leads somewhere else once `web` is a link.
fn links_and_target(path: &Path) -> Vec<PathBuf> {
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::filter::{Rules, patterns_for_paths};

    fn git(dir: &Path, args: &[&str]) {
        text(dir, args).unwrap();
    }

    fn protected(dir: &Path) -> Vec<PathBuf> {
        protected_paths(&[std::fs::canonicalize(dir).unwrap()]).unwrap()
    }

    /// The rules for using git in `dir`, in a mount whose paths start at `base`.
    fn rules(dir: &Path, base: &Path) -> Rules {
        let base = std::fs::canonicalize(base).unwrap();
        Rules::new(&[], &patterns_for_paths(&protected(dir), &base)).unwrap()
    }

    /// A repository with `settings` in its config.
    fn repo_with(settings: &[(&str, &str)]) -> tempfile::TempDir {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "-q"]);
        for (name, value) in settings {
            git(repo.path(), &["config", name, value]);
        }
        repo
    }

    #[test]
    fn included_config_and_the_hooks_path_are_protected() {
        let repo = repo_with(&[
            ("include.path", "../shared.gitconfig"),
            ("core.hooksPath", ".githooks"),
        ]);
        std::fs::write(repo.path().join("shared.gitconfig"), "").unwrap();
        std::fs::create_dir(repo.path().join(".githooks")).unwrap();

        let rules = rules(repo.path(), repo.path());

        for path in ["shared.gitconfig", ".githooks/pre-commit", ".git/config"] {
            assert!(rules.read_only(path), "{path}");
        }
    }

    #[test]
    fn outside_a_repository_only_global_config_is_protected() {
        let outside = tempfile::tempdir().unwrap();

        let paths = protected(outside.path());

        assert_eq!(
            patterns_for_paths(&paths, outside.path()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_hooks_path_can_look_like_a_pattern() {
        let repo = repo_with(&[("core.hooksPath", "[slug]/hooks")]);

        assert!(rules(repo.path(), repo.path()).read_only("[slug]/hooks/pre-commit"));
    }

    /// `core.hooksPath =` turns hooks off. Git refuses an empty include, but only
    /// in config that applies. Neither may stand for the directory it starts at.
    #[test]
    fn an_empty_path_protects_nothing() {
        let repo = repo_with(&[
            ("core.hooksPath", ""),
            ("includeIf.onbranch:x.path", "../team.gitconfig"),
        ]);
        let team = repo.path().join("team.gitconfig");
        std::fs::write(team, "[include]\n\tpath =\n").unwrap();

        let rules = rules(repo.path(), repo.path());

        assert!(!rules.read_only("pre-commit"));
        assert!(!rules.read_only("README.md"));
    }

    /// A repository that only holds hooks can be its own `core.hooksPath`. You
    /// still want to work in it.
    #[test]
    fn hooks_at_the_top_of_the_repository_are_protected_by_name() {
        let repo = repo_with(&[]);
        let absolute = repo.path().to_str().unwrap().to_string();

        for value in [".", &absolute] {
            git(repo.path(), &["config", "core.hooksPath", value]);

            let rules = rules(repo.path(), repo.path());

            assert!(rules.read_only("pre-commit"), "{value}");
            assert!(!rules.read_only("README.md"), "{value}");
            assert!(!rules.read_only("tests/pre-commit"), "{value}");
        }
    }

    /// Otherwise the guest could create the file that git then reads.
    #[test]
    fn files_that_dont_exist_yet_are_protected() {
        let repo = repo_with(&[
            ("core.hooksPath", "tools/hooks"),
            ("include.path", "../team.gitconfig"),
            ("includeIf.onbranch:release.path", "../release.gitconfig"),
        ]);

        let rules = rules(repo.path(), repo.path());

        for path in [
            "tools/hooks/pre-commit",
            "team.gitconfig",
            "release.gitconfig",
        ] {
            assert!(rules.read_only(path), "{path}");
        }
        assert!(!rules.read_only("tools/build.sh"));
    }

    /// The guest can switch to the branch, since git writes `HEAD` in daily use.
    #[test]
    fn config_that_doesnt_apply_right_now_counts_too() {
        let repo = repo_with(&[("includeIf.onbranch:release.path", "../ci/release.gitconfig")]);
        let ci = repo.path().join("ci");
        std::fs::create_dir(&ci).unwrap();
        std::fs::write(
            ci.join("release.gitconfig"),
            "[include]\n\tpath = more.gitconfig\n",
        )
        .unwrap();
        std::fs::write(
            ci.join("more.gitconfig"),
            "[core]\n\thooksPath = ci/hooks\n",
        )
        .unwrap();

        let rules = rules(repo.path(), repo.path());

        for path in ["ci/more.gitconfig", "ci/hooks/pre-commit"] {
            assert!(rules.read_only(path), "{path}");
        }
        assert!(!rules.read_only("ci/build.sh"));
    }

    /// Replacing a link changes what git runs as much as changing the hook.
    #[test]
    fn every_link_on_the_way_is_protected() {
        let repo = repo_with(&[("core.hooksPath", "hooks")]);
        std::fs::create_dir_all(repo.path().join("vendor/tools/hooks")).unwrap();
        symlink("vendor/tools", repo.path().join("tools")).unwrap();
        symlink("web/../tools/hooks", repo.path().join("hooks")).unwrap();

        let rules = rules(repo.path(), repo.path());

        for path in ["hooks", "tools", "vendor/tools/hooks/pre-commit"] {
            assert!(rules.read_only(path), "{path}");
        }
        assert!(!rules.read_only("vendor/tools/build.sh"));
        // With a link in its place, `web/..` would be somewhere else.
        assert!(rules.fixed("web") && !rules.read_only("web/index.html"));
    }

    /// Sharing hooks through a link in `.git/hooks` works without any config.
    #[test]
    fn hooks_can_be_links_to_files_in_the_project() {
        let one = repo_with(&[]);
        symlink(
            "../../scripts/check.sh",
            one.path().join(".git/hooks/pre-commit"),
        )
        .unwrap();
        let all = repo_with(&[]);
        std::fs::remove_dir_all(all.path().join(".git/hooks")).unwrap();
        symlink("../scripts", all.path().join(".git/hooks")).unwrap();

        assert!(rules(one.path(), one.path()).read_only("scripts/check.sh"));
        assert!(!rules(one.path(), one.path()).read_only("scripts/build.sh"));
        assert!(rules(all.path(), all.path()).read_only("scripts/pre-commit"));
    }

    #[test]
    fn hooks_start_at_the_configured_work_tree() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir(dir.path().join("src")).unwrap();
        git(dir.path(), &["init", "-q", "repo"]);
        git(&repo, &["config", "core.worktree", "../../src"]);
        git(&repo, &["config", "core.hooksPath", ".githooks"]);

        assert!(rules(&repo, dir.path()).read_only("src/.githooks/pre-commit"));
    }

    /// Another mount's config can name your project as the hooks folder.
    #[test]
    fn you_can_work_in_the_hooks_folder_of_another_mount() {
        let hooks = tempfile::tempdir().unwrap();
        let hooks_path = std::fs::canonicalize(hooks.path()).unwrap();
        let app = repo_with(&[("core.hooksPath", hooks_path.to_str().unwrap())]);

        let paths = protected_paths(&[hooks_path.clone(), app.path().to_path_buf()]).unwrap();
        let rules = Rules::new(&[], &patterns_for_paths(&paths, &hooks_path)).unwrap();

        assert!(rules.read_only("pre-commit"));
        assert!(!rules.read_only("README.md"));
    }

    /// Git doesn't mind a path it can't expand in config that doesn't apply.
    #[test]
    fn a_path_that_git_cannot_expand_is_skipped() {
        let repo = repo_with(&[
            ("includeIf.onbranch:x.path", "~nobody-has-this-name/config"),
            ("core.hooksPath", ":(optional).githooks"),
        ]);

        assert!(rules(repo.path(), repo.path()).read_only(".githooks/pre-commit"));
    }

    /// Git copies the template into every repository you create or clone.
    #[test]
    fn the_template_for_new_repositories_is_protected() {
        let repo = repo_with(&[("init.templateDir", "template")]);

        let rules = rules(repo.path(), repo.path());

        for path in ["template/hooks/post-checkout", "template/config"] {
            assert!(rules.read_only(path), "{path}");
        }
    }

    #[test]
    fn links_that_go_in_circles_end() {
        let repo = repo_with(&[("core.hooksPath", "a")]);
        symlink("b", repo.path().join("a")).unwrap();
        symlink("a", repo.path().join("b")).unwrap();

        let rules = rules(repo.path(), repo.path());

        assert!(rules.read_only("a") && rules.read_only("b"));
    }

    /// Git prints a name like `ä.gitconfig` in quotes unless it's asked not
    /// to, and a config value doesn't have to be UTF-8.
    #[test]
    fn config_doesnt_have_to_be_ascii() {
        use std::io::Write as _;

        let repo = repo_with(&[("include.path", "../ä.gitconfig")]);
        std::fs::write(repo.path().join("ä.gitconfig"), "[pull]\n\trebase = true\n").unwrap();
        let mut config = std::fs::File::options()
            .append(true)
            .open(repo.path().join(".git/config"))
            .unwrap();
        config.write_all(b"[user]\n\tname = J\xf6rg\n").unwrap();

        assert!(rules(repo.path(), repo.path()).read_only("ä.gitconfig"));
    }

    #[test]
    fn a_repository_that_git_cannot_read_is_an_error() {
        let broken = repo_with(&[]);
        std::fs::write(broken.path().join(".git/config"), "[core\n").unwrap();
        let broken_include = repo_with(&[("includeIf.onbranch:x.path", "../include")]);
        std::fs::write(broken_include.path().join("include"), "[core\n").unwrap();
        let circle = repo_with(&[("includeIf.onbranch:x.path", "../a/include")]);
        std::fs::create_dir(circle.path().join("a")).unwrap();
        std::fs::write(
            circle.path().join("a/include"),
            "[include]\n\tpath = ../a/include\n",
        )
        .unwrap();
        let moved = tempfile::tempdir().unwrap();
        std::fs::write(moved.path().join(".git"), "gitdir: gone\n").unwrap();

        for (dir, message) in [
            (&broken, "bad config line 1"),
            (&broken_include, "bad config line 1"),
            (&circle, "more than 100 files"),
            // Git words this one differently from version to version.
            (&moved, "cannot read git's config"),
        ] {
            let error = protected_paths(&[dir.path().to_path_buf()]).unwrap_err();
            assert!(error.contains(message), "{error}");
        }
    }

    #[test]
    fn all_of_a_mount_inside_the_hooks_path_is_protected() {
        let repo = repo_with(&[("core.hooksPath", ".githooks")]);
        std::fs::create_dir_all(repo.path().join(".githooks/lib")).unwrap();

        for base in [".githooks", ".githooks/lib"] {
            let rules = rules(repo.path(), &repo.path().join(base));

            assert!(rules.read_only("common.sh"), "{base}");
            assert!(rules.read_only("lib/common.sh"), "{base}");
        }
    }

    /// A bare clone that a `.git` file points at, and a `.git` that's a link.
    #[test]
    fn a_git_directory_can_have_another_name() {
        let bare = tempfile::tempdir().unwrap();
        git(bare.path(), &["init", "-q", "--bare", ".bare"]);
        std::fs::write(bare.path().join(".git"), "gitdir: ./.bare\n").unwrap();
        let linked = repo_with(&[]);
        std::fs::rename(linked.path().join(".git"), linked.path().join(".bare")).unwrap();
        symlink(".bare", linked.path().join(".git")).unwrap();

        for dir in [bare.path(), linked.path()] {
            let rules = rules(dir, dir);

            for path in ["hooks/pre-commit", "config", "worktrees/main/commondir"] {
                assert!(rules.read_only(&format!(".bare/{path}")), "{path}");
            }
            // The guest can still commit.
            for path in ["objects/ab/cd", "refs/heads/main", "HEAD"] {
                assert!(!rules.read_only(&format!(".bare/{path}")), "{path}");
            }
        }
    }

    /// The worktrees of a bare repository can be right inside it.
    #[test]
    fn you_can_work_inside_a_bare_repository() {
        let repo = tempfile::tempdir().unwrap();
        git(repo.path(), &["init", "-q", "--bare"]);

        let rules = rules(repo.path(), repo.path());

        for path in ["hooks/pre-commit", "config", "worktrees/main/commondir"] {
            assert!(rules.read_only(path), "{path}");
        }
        assert!(!rules.read_only("main/README.md"));
    }
}
