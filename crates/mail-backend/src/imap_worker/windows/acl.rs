use std::{
    fs::OpenOptions,
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr::{addr_of_mut, null_mut},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, HANDLE},
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
            SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS, SE_FILE_OBJECT,
            TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
        },
        EqualSid, GetAce, GetSecurityDescriptorSacl, IsWellKnownSid, WinLowLabelSid,
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
        INHERITED_ACE, INHERIT_ONLY_ACE, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
        PSECURITY_DESCRIPTOR, PSID, SYSTEM_MANDATORY_LABEL_ACE,
    },
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ADD_FILE,
        FILE_ADD_SUBDIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
    },
};

use super::{launch::wide, Purpose};

const ALLOW_ACE: u8 = 0;
const MANDATORY_LABEL_ACE: u8 = 0x11;
const DIRECTORY_READ: u32 =
    FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
const DATA_FILE: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
const DATA_DIRECTORY: u32 = DIRECTORY_READ
    | FILE_ADD_FILE
    | FILE_ADD_SUBDIRECTORY
    | FILE_DELETE_CHILD
    | FILE_GENERIC_READ
    | FILE_GENERIC_WRITE
    | DELETE;

pub(super) struct LocalAllocation(pub *mut std::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: These allocations are obtained from Win32 APIs that use LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
}

pub(super) fn descriptor(sddl: &str) -> io::Result<LocalAllocation> {
    let mut descriptor = null_mut();
    // SAFETY: The UTF-16 string is NUL terminated and the output is valid for LocalFree.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

pub(super) fn profile_identity(path: &Path) -> io::Result<[u8; 12]> {
    let directory = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The directory handle and the output structure remain live during the call.
    if unsafe { GetFileInformationByHandle(directory.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "profile directory may not be a reparse point",
        ));
    }
    let mut identity = [0; 12];
    identity[..4].copy_from_slice(&info.dwVolumeSerialNumber.to_le_bytes());
    identity[4..8].copy_from_slice(&info.nFileIndexHigh.to_le_bytes());
    identity[8..].copy_from_slice(&info.nFileIndexLow.to_le_bytes());
    Ok(identity)
}

pub(super) fn prepare(
    executable: &Path,
    profile: &Path,
    purpose: Purpose,
    sid: PSID,
) -> io::Result<()> {
    grant(
        executable,
        sid,
        &[(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 0)],
        false,
        false,
    )?;
    if purpose == Purpose::Jmap {
        return Ok(());
    }
    grant(profile, sid, &[(DIRECTORY_READ, 0)], true, false)?;
    for name in ["mail.db", "mail.db-wal", "mail.db-tshm"] {
        grant(&profile.join(name), sid, &[(DATA_FILE, 0)], false, true)?;
    }
    if purpose != Purpose::Imap {
        return Ok(());
    }
    for name in ["blobs", "downloads"] {
        let grants = [
            (DATA_DIRECTORY, CONTAINER_INHERIT_ACE),
            (
                DATA_FILE | DELETE,
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
            ),
        ];
        grant(&profile.join(name), sid, &grants, true, true)?;
    }
    Ok(())
}

fn grant(
    path: &Path,
    sid: PSID,
    grants: &[(u32, u32)],
    directory: bool,
    write: bool,
) -> io::Result<()> {
    grant_inner(path, sid, grants, directory, write).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("configure worker access to {}: {error}", path.display()),
        )
    })
}

fn grant_inner(
    path: &Path,
    sid: PSID,
    grants: &[(u32, u32)],
    directory: bool,
    write: bool,
) -> io::Result<()> {
    let file = OpenOptions::new()
        .access_mode(
            READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | if write { WRITE_OWNER } else { 0 },
        )
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
        .open(path)?;
    let handle = file.as_raw_handle();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The open file and size-correct output remain valid during the call.
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox paths must not be reparse points",
        ));
    }
    let mut dacl = null_mut();
    let mut sacl = null_mut();
    let mut existing: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: The returned ACLs refer into `existing`, an owned LocalAlloc allocation.
    check(unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            &mut sacl,
            &mut existing,
        )
    })?;
    let _existing = LocalAllocation(existing);
    if dacl.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "sandbox paths require an explicit DACL",
        ));
    }
    let missing: Vec<_> = grants
        .iter()
        .copied()
        .filter(|&(access, inheritance)| !has_grant(dacl, sid, access, inheritance))
        .collect();
    let needs_label = write && !has_low_label(sacl, directory);
    if directory && write && (!missing.is_empty() || needs_label) {
        refuse_reparse_descendants(path)?;
    }
    if !missing.is_empty() {
        let entries: Vec<_> = missing
            .iter()
            .map(|&(access, inheritance)| EXPLICIT_ACCESS_W {
                grfAccessPermissions: access,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: inheritance,
                Trustee: TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: sid.cast(),
                    ..Default::default()
                },
            })
            .collect();
        let mut updated = null_mut();
        // SAFETY: Trustee SIDs and old ACL remain live. Win32 allocates the new ACL.
        check(unsafe {
            SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), dacl, &mut updated)
        })?;
        let _updated = LocalAllocation(updated.cast());
        check(unsafe {
            SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                updated,
                null_mut(),
            )
        })?;
    }
    if needs_label {
        label_low(handle, directory)?;
    }
    Ok(())
}

fn has_grant(acl: *const ACL, sid: PSID, access: u32, inheritance: u32) -> bool {
    // SAFETY: The ACL and SID are valid for this inspection and each ACE is
    // checked for its type before reading the rest of its structure.
    unsafe {
        (0..(*acl).AceCount as u32).any(|index| {
            let mut ace = null_mut();
            if GetAce(acl, index, &mut ace) == 0 {
                return false;
            }
            let header = &*ace.cast::<ACE_HEADER>();
            if header.AceType != ALLOW_ACE
                || u32::from(header.AceFlags) & !INHERITED_ACE != inheritance
            {
                return false;
            }
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            (*ace).Mask & access == access
                && EqualSid(addr_of_mut!((*ace).SidStart).cast(), sid) != 0
        })
    }
}

fn has_low_label(acl: *const ACL, inheritable: bool) -> bool {
    if acl.is_null() {
        return false;
    }
    // SAFETY: The ACL is borrowed from the Win32 descriptor. Only inspect mandatory label ACEs.
    unsafe {
        (0..(*acl).AceCount as u32).any(|index| {
            let mut ace = null_mut();
            if GetAce(acl, index, &mut ace) == 0 {
                return false;
            }
            let header = &*ace.cast::<ACE_HEADER>();
            let inherited = u32::from(header.AceFlags);
            if header.AceType != MANDATORY_LABEL_ACE
                || inheritable
                    && inherited & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
                        != (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
            {
                return false;
            }
            let ace = ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>();
            IsWellKnownSid(addr_of_mut!((*ace).SidStart).cast(), WinLowLabelSid) != 0
        })
    }
}

fn label_low(handle: HANDLE, directory: bool) -> io::Result<()> {
    // An AppContainer has low integrity. Windows checks this label before the DACL.
    let label = descriptor(if directory {
        "S:(ML;OICI;NW;;;LW)"
    } else {
        "S:(ML;;NW;;;LW)"
    })?;
    let mut sacl = null_mut();
    let mut present = 0;
    let mut defaulted = 0;
    // SAFETY: `label` owns the security descriptor and keeps its SACL alive.
    if unsafe { GetSecurityDescriptorSacl(label.0, &mut present, &mut sacl, &mut defaulted) } == 0
        || present == 0
        || sacl.is_null()
    {
        return Err(io::Error::other(
            "could not create the mail data integrity label",
        ));
    }
    check(unsafe {
        SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            sacl,
        )
    })
}

pub(super) fn owner_dacl() -> io::Result<LocalAllocation> {
    descriptor("D:P(A;;GA;;;OW)")
}

fn refuse_reparse_descendants(root: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "mail-data ACLs may not propagate through a reparse point",
                ));
            }
            if metadata.is_dir() {
                directories.push(path);
            }
        }
    }
    Ok(())
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
