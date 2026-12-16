use std::path::{Path, PathBuf};

pub fn emit_git_identity() {
    let manifest = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("Cargo provides CARGO_MANIFEST_DIR"),
    );
    let repository = manifest.join("../..");
    println!(
        "cargo:rerun-if-changed={}",
        manifest.join("../build_identity.rs").display()
    );
    println!("cargo:rerun-if-env-changed=LIZARD_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=CI_COMMIT_SHA");
    let marker = repository.join(".git");
    let git_dir = git_directory(&repository);
    println!(
        "cargo:rerun-if-changed={}",
        git_dir
            .as_deref()
            .unwrap_or(marker.as_path())
            .join("HEAD")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        git_dir
            .as_deref()
            .unwrap_or(marker.as_path())
            .join("refs")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        git_dir
            .as_deref()
            .unwrap_or(marker.as_path())
            .join("packed-refs")
            .display()
    );

    let commit = IntoIterator::into_iter(["LIZARD_GIT_COMMIT", "GITHUB_SHA", "CI_COMMIT_SHA"])
        .find_map(|name| std::env::var(name).ok().and_then(normalize_commit))
        .or_else(|| repository_commit(&repository))
        .or_else(|| {
            std::process::Command::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(&repository)
                .output()
                .ok()
                .filter(|output| output.status.success())
                .and_then(|output| String::from_utf8(output.stdout).ok())
                .and_then(normalize_commit)
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=LIZARD_GIT_COMMIT={commit}");
}

fn repository_commit(repository: &Path) -> Option<String> {
    let git_dir = git_directory(repository)?;
    let head = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    let Some(reference) = head.strip_prefix("ref: ") else {
        return normalize_commit(head.to_owned());
    };
    std::fs::read_to_string(git_dir.join(reference))
        .ok()
        .and_then(normalize_commit)
        .or_else(|| {
            std::fs::read_to_string(git_dir.join("packed-refs"))
                .ok()?
                .lines()
                .filter(|line| !line.starts_with(['#', '^']))
                .find_map(|line| {
                    let (commit, name) = line.split_once(' ')?;
                    (name == reference).then(|| commit.to_owned())
                })
                .and_then(normalize_commit)
        })
}

fn git_directory(repository: &Path) -> Option<PathBuf> {
    let marker = repository.join(".git");
    if marker.is_dir() {
        Some(marker)
    } else {
        let relative = std::fs::read_to_string(marker)
            .ok()?
            .trim()
            .strip_prefix("gitdir: ")?
            .to_owned();
        let path = PathBuf::from(relative);
        if path.is_absolute() {
            Some(path)
        } else {
            Some(repository.join(path))
        }
    }
}

fn normalize_commit(value: String) -> Option<String> {
    let value = value.trim();
    (value.len() >= 7 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value[..value.len().min(12)].to_ascii_lowercase())
}
