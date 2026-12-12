use super::Token;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct Record {
    port: u16,
    token: String,
}

impl Drop for Record {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

pub(super) struct Runtime(PathBuf);

impl Runtime {
    pub fn prepare(profile: &Path) -> io::Result<Self> {
        fs::create_dir_all(profile)?;
        let path = profile.join("http-runtime");
        private_directory(&path)?;
        Ok(Self(path))
    }

    pub fn read_setting<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
    ) -> io::Result<Option<T>> {
        read_record(&self.0.join(name), 1024 * 1024)
    }

    pub fn write_setting(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        write_record(&self.0.join(name), value)
    }

    pub fn update_settings(
        &self,
        name: &str,
        update: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        protect_file(&mut options);
        let guard = options.open(self.0.join("preferences.lock"))?;
        FileExt::lock_exclusive(&guard)?;
        let mut settings = self.read_setting(name)?.unwrap_or_default();
        update(&mut settings);
        self.write_setting(name, &settings)
    }

    pub fn claim(&self) -> io::Result<Owner> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        protect_file(&mut options);
        let lock = options.open(self.0.join("server.lock"))?;
        FileExt::try_lock_exclusive(&lock)?;
        let record = self.0.join("local.json");
        match fs::remove_file(&record) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        Ok(Owner {
            _lock: lock,
            record,
        })
    }

    pub fn lock_pairing(&self) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        protect_file(&mut options);
        let lock = options.open(self.0.join("pairing.lock"))?;
        FileExt::try_lock_exclusive(&lock)?;
        Ok(lock)
    }

    pub fn lookup(&self) -> io::Result<Option<(u16, Token)>> {
        let Some(record) = read_record::<Record>(&self.0.join("local.json"), 256)? else {
            return Ok(None);
        };
        let token = Token::from_encoded(&record.token)
            .ok_or_else(|| io::Error::other("Invalid local token record"))?;
        if record.port == 0 {
            return Err(io::Error::other("Invalid local backend port"));
        }
        Ok(Some((record.port, token)))
    }
}

pub(super) struct Owner {
    _lock: File,
    record: PathBuf,
}

impl Owner {
    pub fn publish(&self, port: u16, token: &Token) -> io::Result<()> {
        write_record(
            &self.record,
            &Record {
                port,
                token: token.encode().to_string(),
            },
        )
    }
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> io::Result<Option<T>> {
    let mut options = OpenOptions::new();
    options.read(true);
    protect_file(&mut options);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(
            "Backend runtime record exceeds its size limit",
        ));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn write_record(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let temporary = path.with_extension(uuid::Uuid::new_v4().to_string());
    let data = Zeroizing::new(serde_json::to_vec(value)?);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    protect_file(&mut options);
    let written = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(&data)?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.record);
    }
}

#[cfg(unix)]
fn private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let mut builder = fs::DirBuilder::new();
    match builder.mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no pointer arguments or side effects.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Backend runtime directory must be private to the current OS user",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn protect_file(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
}

#[cfg(windows)]
fn private_directory(path: &Path) -> io::Result<()> {
    use std::{
        os::windows::{ffi::OsStrExt, fs::MetadataExt},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SetFileSecurityW,
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
    };
    let policy: Vec<u16> = "D:P(A;OICI;FA;;;OW)".encode_utf16().chain([0]).collect();
    let path_wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: Both strings are NUL-terminated, the output descriptor is freed
    // with LocalFree, and it remains live for the filesystem operations.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            policy.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = (|| {
            if CreateDirectoryW(path_wide.as_ptr(), &attributes) != 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Invalid backend runtime directory",
                ));
            }
            if SetFileSecurityW(
                path_wide.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        LocalFree(descriptor);
        result
    }
}

#[cfg(windows)]
fn protect_file(options: &mut OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
}
