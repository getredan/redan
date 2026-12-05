//! `redan image`: create, list, update, remove and import images, and
//! build the agent images redan ships.

use redan::dirs::Dirs;
use redan::image;

use crate::cmd::{self, Failure};

/// `redan image create`.
pub(crate) fn create(
    name: &str,
    packages: &[String],
    run_commands: &[String],
    dirs: &Dirs,
) -> Result<(), Failure> {
    if packages.is_empty() && run_commands.is_empty() {
        eprintln!("warning: creating image with no packages or commands. Use --packages or --run.");
    }
    image::create(name, packages, run_commands, dirs)
        .map_err(|e| Failure::from(format!("image create failed: {e}")))?;
    Ok(())
}

/// `redan image list`: each image with its size and age.
pub(crate) fn list(dirs: &Dirs) {
    let images = image::list(dirs);
    if images.is_empty() {
        eprintln!("no images. Create one with: redan image create <name> --packages 'nodejs npm'");
    } else {
        for name in images {
            let Ok(path) = image::image_path(&name, dirs) else {
                continue;
            };
            let size = dir_size(&path);
            let age = if let Some(meta) = redan::image_meta::ImageMeta::load(&path)
                && let Some(days) = meta.age_days()
            {
                format!("  ({days}d ago)")
            } else {
                String::new()
            };
            println!("{name:20} {}{}", humanize_bytes(size), age);
        }
    }
}

/// `redan image remove`.
pub(crate) fn remove(name: &str, dirs: &Dirs) -> Result<(), Failure> {
    image::remove(name, dirs).map_err(|e| Failure::from(format!("remove failed: {e}")))?;
    eprintln!("removed image '{name}'");
    Ok(())
}

/// Where `redan image import` takes an image from.
enum Source {
    Docker(String),
    Dockerfile(String),
    Devcontainer(String),
}

/// `redan image import`. The source is checked before `force` removes
/// anything.
pub(crate) fn import(
    name: &str,
    from: Option<String>,
    dockerfile: Option<String>,
    devcontainer: Option<String>,
    force: bool,
    dirs: &Dirs,
) -> Result<(), Failure> {
    let source = if let Some(docker_image) = from {
        Source::Docker(docker_image)
    } else if let Some(path) = dockerfile {
        Source::Dockerfile(path)
    } else if let Some(path) = devcontainer {
        Source::Devcontainer(path)
    } else {
        return Err(Failure::from(
            "specify --from <image>, --dockerfile <path>, or --devcontainer <path>",
        ));
    };
    import_image(name, source, force, dirs)
        .map_err(|e| Failure::from(format!("import failed: {e}")))
}

pub(crate) fn update(name: &str, dirs: &Dirs) -> Result<(), Failure> {
    let path = match image::image_path(name, dirs) {
        Ok(p) => p,
        Err(e) => {
            return Err(Failure::from(format!("error: {e}")));
        }
    };
    if !path.exists() {
        return Err(Failure::from(format!("image '{name}' not found")));
    }

    let Some(meta) = redan::image_meta::ImageMeta::load(&path) else {
        return Err(Failure::from(format!(
            "image '{name}' has no build metadata (cannot determine how it was built)\n  \
             remove and rebuild manually: redan image remove {name}"
        )));
    };

    eprintln!("updating image '{name}'...");

    if matches!(meta.source, redan::image_meta::ImageSource::Unknown) {
        return Err(Failure::from(format!(
            "image '{name}' was built from an unknown source, cannot update\n  \
             remove and rebuild manually: redan image remove {name}"
        )));
    }

    // Move old image aside so we can restore it if the rebuild fails.
    // The build functions require the destination not to exist.
    let backup = path.with_extension("bak");
    if let Err(e) = std::fs::rename(&path, &backup) {
        return Err(Failure::from(format!("cannot back up old image: {e}")));
    }

    let result = match &meta.source {
        redan::image_meta::ImageSource::Dockerfile { path } => {
            image::import_dockerfile(name, path, dirs)
        }
        redan::image_meta::ImageSource::Docker { image: img } => {
            image::import_docker(name, img, dirs)
        }
        redan::image_meta::ImageSource::Devcontainer { path } => {
            let config_path = cmd::init::resolve_devcontainer_path(path);
            image::import_devcontainer(name, &config_path, dirs)
        }
        redan::image_meta::ImageSource::Create {
            packages,
            run_commands,
        } => image::create(name, packages, run_commands, dirs),
        redan::image_meta::ImageSource::Unknown => unreachable!(),
    };

    match result {
        Ok(_) => {
            let _ = std::fs::remove_dir_all(&backup);
            eprintln!("image '{name}' updated");
        }
        Err(e) => {
            eprintln!("update failed: {e}");
            // Restore the old image so the user isn't left with nothing
            let message = if let Err(restore_err) = std::fs::rename(&backup, &path) {
                eprintln!("cannot restore old image: {restore_err}");
                format!("  backup is at: {}", backup.display())
            } else {
                "old image restored".to_string()
            };
            return Err(Failure::from(message));
        }
    }
    Ok(())
}

fn import_image(name: &str, source: Source, force: bool, dirs: &Dirs) -> std::io::Result<()> {
    if force
        && let Ok(path) = image::image_path(name, dirs)
        && path.exists()
    {
        eprintln!("removing existing image '{name}'...");
        image::remove(name, dirs)?;
    }
    match source {
        Source::Docker(docker_image) => image::import_docker(name, &docker_image, dirs)?,
        Source::Dockerfile(path) => image::import_dockerfile(name, &path, dirs)?,
        Source::Devcontainer(path) => {
            let config_path = cmd::init::resolve_devcontainer_path(&path);
            image::import_devcontainer(name, &config_path, dirs)?
        }
    };
    Ok(())
}

/// Build an agent image from a Dockerfile embedded in the binary.
pub(crate) fn build_bundled_image(name: &str, dirs: &Dirs) -> std::io::Result<std::path::PathBuf> {
    /// Each agent's Dockerfile with the npm manifest and lockfile it copies.
    const AGENT_IMAGES: &[(&str, [(&str, &str); 3])] = &[
        (
            "claude-code",
            [
                (
                    "Dockerfile",
                    include_str!("../../dockerfiles/claude-code/Dockerfile"),
                ),
                (
                    "package.json",
                    include_str!("../../dockerfiles/claude-code/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../../dockerfiles/claude-code/package-lock.json"),
                ),
            ],
        ),
        (
            "pi",
            [
                (
                    "Dockerfile",
                    include_str!("../../dockerfiles/pi/Dockerfile"),
                ),
                (
                    "package.json",
                    include_str!("../../dockerfiles/pi/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../../dockerfiles/pi/package-lock.json"),
                ),
            ],
        ),
        (
            "opencode",
            [
                (
                    "Dockerfile",
                    include_str!("../../dockerfiles/opencode/Dockerfile"),
                ),
                (
                    "package.json",
                    include_str!("../../dockerfiles/opencode/package.json"),
                ),
                (
                    "package-lock.json",
                    include_str!("../../dockerfiles/opencode/package-lock.json"),
                ),
            ],
        ),
    ];

    let Some((_, files)) = AGENT_IMAGES.iter().find(|(image, _)| *image == name) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no bundled Dockerfile for image '{name}'"),
        ));
    };

    let tmp = std::env::temp_dir().join(format!("redan-{name}-build"));
    std::fs::create_dir_all(&tmp)?;
    for (file, content) in files {
        std::fs::write(tmp.join(file), content)?;
    }
    let df_path = tmp.join("Dockerfile");
    let result = image::import_dockerfile(name, df_path.to_str().unwrap_or(""), dirs);
    let _ = std::fs::remove_dir_all(&tmp);
    result
}

fn dir_size(path: &std::path::Path) -> u64 {
    walkdir::WalkDir::new(path)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

fn humanize_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    const GB: u64 = 1024 * 1024 * 1024;
    if bytes < KB {
        format!("{bytes} B")
    } else if bytes < MB {
        format!("{} KB", one_decimal(bytes, KB))
    } else if bytes < GB {
        format!("{} MB", one_decimal(bytes, MB))
    } else {
        format!("{} GB", one_decimal(bytes, GB))
    }
}

/// `bytes / unit` rounded to one decimal place (ties to even), as `"N.D"`.
/// Integer arithmetic keeps large sizes exact, unlike a round trip through `f64`.
fn one_decimal(bytes: u64, unit: u64) -> String {
    let scaled = u128::from(bytes) * 10;
    let unit = u128::from(unit);
    let mut tenths = scaled / unit;
    let rem = scaled % unit;
    if rem * 2 > unit || (rem * 2 == unit && tenths % 2 == 1) {
        tenths += 1;
    }
    format!("{}.{}", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn humanize_bytes_picks_unit_and_rounds_to_one_decimal() {
        assert_eq!(humanize_bytes(0), "0 B");
        assert_eq!(humanize_bytes(1023), "1023 B");
        assert_eq!(humanize_bytes(1024), "1.0 KB");
        assert_eq!(humanize_bytes(1536), "1.5 KB");
        assert_eq!(humanize_bytes(1024 * 1024 - 1), "1024.0 KB");
        assert_eq!(humanize_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(humanize_bytes(3 * 1024 * 1024 * 1024 / 2), "1.5 GB");
    }

    #[test]
    fn humanize_bytes_rounds_exact_ties_to_even() {
        assert_eq!(humanize_bytes(1280), "1.2 KB");
        assert_eq!(humanize_bytes(1792), "1.8 KB");
    }

    #[test]
    fn humanize_bytes_handles_u64_max() {
        assert_eq!(humanize_bytes(u64::MAX), "17179869184.0 GB");
    }
}
