//! Where redan keeps its files on the host.
//!
//! `main` reads the environment once into a [`Dirs`] and passes it down, so
//! no other module looks at `$HOME` or the XDG variables, and a test can
//! point every store at a temp dir without touching the process environment.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// redan's directories, each already ending in `redan`.
#[derive(Debug, Clone)]
pub struct Dirs {
    home: PathBuf,
    config: PathBuf,
    state: PathBuf,
    data: PathBuf,
    cache: PathBuf,
}

impl Dirs {
    /// The directories for the environment `lookup` reads.
    ///
    /// Following the [XDG base directory spec](https://specifications.freedesktop.org/basedir-spec/latest/),
    /// `XDG_STATE_HOME`, `XDG_DATA_HOME` and `XDG_CACHE_HOME` count only when
    /// they hold an absolute path, and the defaults sit under `$HOME`. Your
    /// config is always `~/.config/redan`.
    ///
    /// # Errors
    ///
    /// Returns a message when `$HOME` isn't an absolute UTF-8 path. An
    /// `XDG_*` variable that isn't one is ignored like an unset one, since
    /// the image path goes to libkrun as a string.
    pub fn from_env(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        let Some(home) = usable_path(lookup("HOME")) else {
            return Err(
                "$HOME isn't set to an absolute path, so redan can't find its config, \
                 state and image directories"
                    .into(),
            );
        };
        let base = |var: &str, default: &str| {
            usable_path(lookup(var))
                .unwrap_or_else(|| home.join(default))
                .join("redan")
        };
        Ok(Self {
            config: home.join(".config/redan"),
            state: base("XDG_STATE_HOME", ".local/state"),
            data: base("XDG_DATA_HOME", ".local/share"),
            cache: base("XDG_CACHE_HOME", ".cache"),
            home,
        })
    }

    /// The directories for redan's own environment.
    ///
    /// # Errors
    ///
    /// The same as [`Dirs::from_env`].
    pub fn current() -> Result<Self, String> {
        Self::from_env(|var| std::env::var_os(var))
    }

    /// Your home directory.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// `~/.config/redan`: your config and the credentials `redan login`
    /// stores.
    #[must_use]
    pub fn config(&self) -> &Path {
        &self.config
    }

    /// `~/.local/state/redan`: sessions, agent homes and the trust store.
    #[must_use]
    pub fn state(&self) -> &Path {
        &self.state
    }

    /// `~/.local/share/redan`: images.
    #[must_use]
    pub fn data(&self) -> &Path {
        &self.data
    }

    /// `~/.cache/redan`: downloads that can be fetched again.
    #[must_use]
    pub fn cache(&self) -> &Path {
        &self.cache
    }
}

/// `value` as a path, or `None` when it's unset, relative or not UTF-8.
fn usable_path(value: Option<OsString>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    if path.is_absolute() && path.to_str().is_some() {
        Some(path)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(vars: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            vars.iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.into())
        }
    }

    #[test]
    fn the_directories_default_to_your_home() {
        let dirs = Dirs::from_env(lookup(&[("HOME", "/home/you")])).unwrap();

        assert_eq!(dirs.home(), Path::new("/home/you"));
        assert_eq!(dirs.config(), Path::new("/home/you/.config/redan"));
        assert_eq!(dirs.state(), Path::new("/home/you/.local/state/redan"));
        assert_eq!(dirs.data(), Path::new("/home/you/.local/share/redan"));
        assert_eq!(dirs.cache(), Path::new("/home/you/.cache/redan"));
    }

    #[test]
    fn absolute_xdg_directories_win() {
        let dirs = Dirs::from_env(lookup(&[
            ("HOME", "/home/you"),
            ("XDG_STATE_HOME", "/state"),
            ("XDG_DATA_HOME", "/data"),
            ("XDG_CACHE_HOME", "/cache"),
        ]))
        .unwrap();

        assert_eq!(dirs.state(), Path::new("/state/redan"));
        assert_eq!(dirs.data(), Path::new("/data/redan"));
        assert_eq!(dirs.cache(), Path::new("/cache/redan"));
        assert_eq!(dirs.config(), Path::new("/home/you/.config/redan"));
    }

    /// The spec says to ignore a relative or empty value, which would
    /// otherwise put redan's files under whatever directory you're in.
    #[test]
    fn relative_or_empty_xdg_directories_are_ignored() {
        let dirs = Dirs::from_env(lookup(&[
            ("HOME", "/home/you"),
            ("XDG_STATE_HOME", ""),
            ("XDG_DATA_HOME", "share"),
        ]))
        .unwrap();

        assert_eq!(dirs.state(), Path::new("/home/you/.local/state/redan"));
        assert_eq!(dirs.data(), Path::new("/home/you/.local/share/redan"));
    }

    /// The image path goes to libkrun as a string, so a directory that isn't
    /// UTF-8 would boot from a different path than the one redan checked.
    #[test]
    fn an_xdg_directory_that_is_not_utf8_is_ignored() {
        use std::os::unix::ffi::OsStringExt;

        let dirs = Dirs::from_env(|name| match name {
            "HOME" => Some("/home/you".into()),
            "XDG_DATA_HOME" => Some(OsString::from_vec(b"/tmp/redan-\xff".to_vec())),
            _ => None,
        })
        .unwrap();

        assert_eq!(dirs.data(), Path::new("/home/you/.local/share/redan"));
    }

    #[test]
    fn redan_needs_an_absolute_home() {
        for vars in [&[][..], &[("HOME", "")], &[("HOME", "you")]] {
            let error = Dirs::from_env(lookup(vars)).unwrap_err();
            assert!(
                error.contains("$HOME isn't set to an absolute path"),
                "{error}"
            );
        }
    }
}
