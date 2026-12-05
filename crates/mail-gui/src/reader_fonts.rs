#[derive(Clone)]
pub(super) struct Warning {
    pub missing: Vec<String>,
    pub install: Option<&'static str>,
}

impl Warning {
    #[cfg(windows)]
    pub(super) fn detect() -> Option<Self> {
        // The Windows renderer embeds its approved faces in the executable.
        None
    }

    #[cfg(not(windows))]
    pub(super) fn detect() -> Option<Self> {
        let missing = lizard::text::missing_required_system_fonts();
        if missing.is_empty() {
            return None;
        }
        Some(Self {
            missing,
            install: install_hint(),
        })
    }
}

#[cfg(target_os = "macos")]
fn install_hint() -> Option<&'static str> {
    Some("Open a complete Lizard Mail.app bundle with its renderer and bundled fonts.")
}

#[cfg(not(any(target_os = "macos", windows)))]
fn install_hint() -> Option<&'static str> {
    let os_release = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    install_command(&os_release)
}

#[cfg(any(not(any(target_os = "macos", windows)), test))]
fn install_command(os_release: &str) -> Option<&'static str> {
    fn command(id: &str) -> Option<&'static str> {
        match id {
            "debian" | "ubuntu" => Some("sudo apt install fonts-dejavu"),
            "fedora" | "rhel" | "centos" | "rocky" | "almalinux" | "ol" => {
                Some("sudo dnf install dejavu-sans-fonts dejavu-serif-fonts dejavu-sans-mono-fonts")
            }
            _ => None,
        }
    }

    let mut id = "";
    let mut like = "";
    for line in os_release.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']);
        match key {
            "ID" => id = value,
            "ID_LIKE" => like = value,
            _ => {}
        }
    }
    command(id).or_else(|| like.split_ascii_whitespace().find_map(command))
}

#[cfg(test)]
mod tests {
    use super::install_command;

    #[test]
    fn advises_the_package_manager_for_known_distributions_and_derivatives() {
        for id in ["debian", "ubuntu", "linuxmint"] {
            assert_eq!(
                install_command(&format!("ID={id}\nID_LIKE=\"ubuntu debian\"\n")),
                Some("sudo apt install fonts-dejavu")
            );
        }
        for release in [
            "ID=fedora",
            "ID=rhel",
            "ID=derivative\nID_LIKE='rhel fedora'",
        ] {
            assert_eq!(
                install_command(release),
                Some(
                    "sudo dnf install dejavu-sans-fonts dejavu-serif-fonts dejavu-sans-mono-fonts"
                )
            );
        }
        assert_eq!(install_command("ID=other\nID_LIKE=notdebian"), None);
        assert_eq!(install_command(""), None);
    }
}
