use std::path::{Path, PathBuf};

const DEFAULT_LIBEXEC_DIR: &str = "/usr/libexec/lizard-mail";

pub(crate) fn discover(name: &str) -> PathBuf {
    let executable = std::env::current_exe().ok();
    discover_from(
        executable.as_deref(),
        name,
        Path::new(option_env!("LIZARD_MAIL_LIBEXEC_DIR").unwrap_or(DEFAULT_LIBEXEC_DIR)),
    )
}

fn discover_from(executable: Option<&Path>, name: &str, libexec: &Path) -> PathBuf {
    let Some(directory) = executable.and_then(Path::parent) else {
        return PathBuf::from(name);
    };
    let beside = directory.join(name);
    if beside.is_file() {
        return beside;
    }

    // Cargo keeps the public binaries in the profile directory. Test
    // executables can be under deps/ or under build/<crate>/<hash>/out/.
    let cargo_profile = match directory.file_name().and_then(|value| value.to_str()) {
        Some("deps") => directory.parent(),
        Some("out") => directory
            .ancestors()
            .nth(3)
            .filter(|build| build.ends_with("build"))
            .and_then(Path::parent),
        _ => None,
    };
    if let Some(profile) = cargo_profile {
        let cargo_binary = profile.join(name);
        if cargo_binary.is_file() {
            return cargo_binary;
        }
    }

    // Native packages deliberately keep internal workers out of PATH. This
    // fallback is considered only after the sibling layout used by portable
    // archives, so an unpacked release remains self-contained.
    if libexec.is_absolute() {
        let installed = libexec.join(name);
        if installed.is_file() {
            return installed;
        }
    }
    beside
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_portable_sibling_then_cargo_then_libexec() {
        let root = tempfile::tempdir().unwrap();
        let debug = root.path().join("target/debug");
        let deps = debug.join("deps");
        let libexec = root.path().join("usr/libexec/lizard-mail");
        std::fs::create_dir_all(&deps).unwrap();
        std::fs::create_dir_all(&libexec).unwrap();
        let executable = deps.join("integration-test");
        let name = "lizard-mail-worker";

        std::fs::write(libexec.join(name), b"worker").unwrap();
        assert_eq!(
            discover_from(Some(&executable), name, &libexec),
            libexec.join(name)
        );

        std::fs::write(debug.join(name), b"worker").unwrap();
        assert_eq!(
            discover_from(Some(&executable), name, &libexec),
            debug.join(name)
        );

        std::fs::write(deps.join(name), b"worker").unwrap();
        assert_eq!(
            discover_from(Some(&executable), name, &libexec),
            deps.join(name)
        );
    }

    #[test]
    fn never_uses_a_relative_libexec_fallback() {
        let executable = Path::new("/tmp/lizard/bin/lizard-mail-tui");
        assert_eq!(
            discover_from(Some(executable), "worker", Path::new("relative")),
            Path::new("/tmp/lizard/bin/worker")
        );
    }

    #[test]
    fn finds_cargo_workers_from_the_build_output_layout() {
        let root = tempfile::tempdir().unwrap();
        let debug = root.path().join("target/debug");
        let name = "lizard-mail-worker";
        let executable = debug.join("build/lizard-mail-gui/640a0519e4165e9a/out/gui_workflows");
        let libexec = root.path().join("usr/libexec/lizard-mail");
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&libexec).unwrap();
        std::fs::write(debug.join(name), b"worker").unwrap();
        std::fs::write(libexec.join(name), b"worker").unwrap();
        assert_eq!(
            discover_from(Some(&executable), name, &libexec),
            debug.join(name)
        );
        let unrelated = debug.join("unrelated/lizard-mail-gui/640a0519e4165e9a/out/gui_workflows");
        assert_eq!(
            discover_from(Some(&unrelated), name, &libexec),
            libexec.join(name)
        );
    }
}
