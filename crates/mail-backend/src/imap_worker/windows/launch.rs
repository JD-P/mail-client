use super::acl;
use crate::imap_worker::WorkerLimits;
use sha2::{Digest, Sha256};
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{
        SetHandleInformation, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE_FLAG_INHERIT,
    },
    Security::{
        AccessCheck, DuplicateToken, EqualSid, FreeSid, GetTokenInformation,
        Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
        SecurityIdentification, TokenAppContainerSid, TokenCapabilities, TokenIsAppContainer,
        GENERIC_MAPPING, PRIVILEGE_SET, PSID, SECURITY_CAPABILITIES,
        TOKEN_APPCONTAINER_INFORMATION, TOKEN_DUPLICATE, TOKEN_QUERY,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_BASIC_LIMIT_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOB_OBJECT_LIMIT_PROCESS_TIME,
        },
        Pipes::CreatePipe,
        Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
            GetProcessMitigationPolicy, InitializeProcThreadAttributeList, OpenProcessToken,
            ProcessChildProcessPolicy, ProcessSystemCallDisablePolicy, ResumeThread,
            UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
            CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            STARTUPINFOW,
        },
        WindowsProgramming::{
            PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        },
    },
};

// Use the same creation mitigations as the Windows renderer. This worker's
// extra file and socket access is set up separately by the supervisor.
const WIN32K_LOCKDOWN: u64 = 1 << 28;

pub(super) fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

pub(super) fn native_error(operation: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("{operation}: {error}"))
}

struct Package(PSID);

impl Package {
    fn name(profile: &Path, purpose: &str) -> io::Result<Vec<u16>> {
        let mut hash = Sha256::new();
        for unit in profile.as_os_str().encode_wide() {
            hash.update(unit.to_le_bytes());
        }
        // A directory created at a former profile path must receive a fresh
        // identity even if an older profile kept its ACLs after a move.
        hash.update(acl::profile_identity(profile)?);
        Ok(wide(format!(
            "Lizard.Mail.{purpose}.{}",
            hex::encode(&hash.finalize()[..20])
        )))
    }

    fn derive(profile: &Path, purpose: &str) -> io::Result<Self> {
        let mut sid = null_mut();
        // SAFETY: The input is terminated and the output is owned by FreeSid on success.
        let status = unsafe {
            DeriveAppContainerSidFromAppContainerName(Self::name(profile, purpose)?.as_ptr(), &mut sid)
        };
        if status < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "derive IMAP AppContainer SID: {status:#010x}"
            )));
        }
        Ok(Self(sid))
    }

    fn register(profile: &Path, purpose: &str) -> io::Result<Self> {
        let mut sid = null_mut();
        // SAFETY: The string parameters are terminated and no capability array is supplied.
        let status = unsafe {
            CreateAppContainerProfile(
                Self::name(profile, purpose)?.as_ptr(),
                wide(format!("Lizard Mail {purpose}")).as_ptr(),
                wide("Isolated mail synchronization").as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if !sid.is_null() {
            drop(Self(sid));
        }
        const ALREADY_REGISTERED: i32 = (0x8007_0000 | ERROR_ALREADY_EXISTS) as i32;
        if status < 0 && status != ALREADY_REGISTERED {
            return Err(io::Error::other(format!(
                "register IMAP AppContainer: {status:#010x}"
            )));
        }
        Self::derive(profile, purpose)
    }
}

impl Drop for Package {
    fn drop(&mut self) {
        // SAFETY: This SID came from the AppContainer allocation API.
        unsafe { FreeSid(self.0) };
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: The initial call queries the size, then the aligned buffer stays live until drop.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes) };
        if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(native_error("size IMAP process attributes"));
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(native_error("initialize IMAP process attributes"));
        }
        Ok(Self(storage))
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    fn set(&mut self, kind: u32, value: &impl Sized) -> io::Result<()> {
        // SAFETY: The attribute values remain in the caller's stack frame through process creation.
        if unsafe {
            UpdateProcThreadAttribute(
                self.raw(),
                0,
                kind as usize,
                std::ptr::from_ref(value).cast::<c_void>(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(native_error(&format!(
                "set IMAP process attribute {kind:#x}"
            )));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: The attribute list was initialized and is still live.
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

fn job(limits: &WorkerLimits) -> io::Result<OwnedHandle> {
    let memory = usize::try_from(limits.memory_bytes).map_err(io::Error::other)?;
    let cpu = i64::try_from(limits.cpu_seconds)
        .ok()
        .and_then(|value| value.checked_mul(10_000_000))
        .ok_or_else(|| io::Error::other("IMAP worker CPU limit is out of range"))?;
    // SAFETY: A null security descriptor and name create a private unnamed job.
    let handle = unsafe { CreateJobObjectW(null(), null()) };
    if handle.is_null() {
        return Err(native_error("create IMAP worker job"));
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
            PerProcessUserTimeLimit: cpu,
            ActiveProcessLimit: 1,
            LimitFlags: JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_PROCESS_TIME,
            ..Default::default()
        },
        ProcessMemoryLimit: memory,
        ..Default::default()
    };
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(native_error("set IMAP worker job limits"));
    }
    Ok(job)
}

fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut input = null_mut();
    let mut output = null_mut();
    // SAFETY: CreatePipe returns distinct, owned, non-inheritable handles on success.
    if unsafe { CreatePipe(&mut input, &mut output, null(), 0) } == 0 {
        return Err(native_error("create IMAP worker pipe"));
    }
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(input),
            OwnedHandle::from_raw_handle(output),
        )
    })
}

pub(super) struct Child {
    pub(super) process: OwnedHandle,
    // Closing the job terminates the worker if its request is cancelled.
    _job: OwnedHandle,
}

impl Child {
    pub(super) async fn success(&self) -> io::Result<()> {
        // Exit is checked after receiving the reply. Poll without blocking the
        // application's async runtime or duplicating the job's lifetime.
        loop {
            // SAFETY: The process handle stays live throughout the wait and query.
            match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
                windows_sys::Win32::Foundation::WAIT_OBJECT_0 => break,
                windows_sys::Win32::Foundation::WAIT_TIMEOUT => {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await
                }
                _ => return Err(native_error("wait for IMAP worker")),
            }
        }
        let mut status = 0;
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut status) } == 0 {
            return Err(native_error("read IMAP worker exit status"));
        }
        if status != 0 {
            return Err(io::Error::other(format!(
                "IMAP worker exited with {status:#010x}"
            )));
        }
        Ok(())
    }
}

pub(super) fn spawn(
    executable: &Path,
    profile: &Path,
    limits: &WorkerLimits,
    mode: &str,
    broker: RawHandle,
) -> io::Result<(Child, File, File, Option<File>)> {
    let jmap = mode == crate::jmap::WORKER_MODE;
    let package = Package::register(profile, if jmap { "Jmap" } else { "Imap" })?;
    acl::prepare(executable, (!jmap).then_some(profile), package.0)?;
    let job = job(limits)?;
    let (input, to_worker) = pipe()?;
    let (from_worker, output) = pipe()?;
    // Only the synthetic probe can report raw diagnostics. Ordinary worker
    // stderr may include message input and must stay outside supervisor logs.
    let (diagnostics, error) = if mode == "--windows-sandbox-probe" {
        let (reader, writer) = pipe()?;
        (Some(File::from(reader)), writer)
    } else {
        let sink = std::fs::OpenOptions::new().write(true).open(r"\\.\NUL")?;
        (None, sink.into())
    };
    let handles = [
        input.as_raw_handle(),
        output.as_raw_handle(),
        error.as_raw_handle(),
        broker,
    ];
    for handle in handles {
        // SAFETY: Only the child endpoints and diagnostic sink are inherited, through the handle list below.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(native_error("make IMAP worker handle inheritable"));
        }
    }
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: package.0,
        ..Default::default()
    };
    let packages = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let child_process = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let jobs = [job.as_raw_handle()];
    let mut attributes = Attributes::new(6)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        &packages,
    )?;
    attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_process)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &WIN32K_LOCKDOWN)?;
    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: handles[0],
            hStdOutput: handles[1],
            hStdError: handles[2],
            ..Default::default()
        },
        lpAttributeList: attributes.raw(),
    };
    let root = std::env::var_os("SystemRoot")
        .ok_or_else(|| io::Error::other("SystemRoot is unavailable"))?;
    let local = std::env::var_os("LOCALAPPDATA")
        .ok_or_else(|| io::Error::other("LocalAppData is unavailable"))?;
    let temp = Path::new(&local).join("Temp");
    let mut environment: Vec<u16> = Vec::new();
    for (name, value) in [
        ("LOCALAPPDATA=", local.as_os_str()),
        ("SystemRoot=", root.as_os_str()),
        ("TEMP=", temp.as_os_str()),
        ("TMP=", temp.as_os_str()),
    ] {
        environment.extend(name.encode_utf16());
        environment.extend(value.encode_wide().chain([0]));
    }
    environment.push(0);
    let mut command: Vec<u16> = [b'"' as u16]
        .into_iter()
        .chain(executable.as_os_str().encode_wide())
        .chain(format!("\" {mode} {}", broker as usize).encode_utf16())
        .chain([0])
        .collect();
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: All UTF-16 buffers, startup records, and attributes live through CreateProcessW.
    if unsafe {
        CreateProcessW(
            wide(executable).as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            wide(root).as_ptr(),
            &startup.StartupInfo,
            &mut process,
        )
    } == 0
    {
        return Err(native_error("launch IMAP AppContainer"));
    }
    let process_handle = unsafe { OwnedHandle::from_raw_handle(process.hProcess) };
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(process.hThread) };
    if unsafe { ResumeThread(thread_handle.as_raw_handle()) } == u32::MAX {
        return Err(native_error("resume IMAP worker"));
    }
    Ok((
        Child {
            process: process_handle,
            _job: job,
        },
        File::from(to_worker),
        File::from(from_worker),
        diagnostics,
    ))
}

pub(super) fn verify(profile: Option<&Path>) -> io::Result<()> {
    let current = unsafe { GetCurrentProcess() };
    let mut token = null_mut();
    // SAFETY: OpenProcessToken and subsequent queries use the current process only.
    if unsafe { OpenProcessToken(current, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
        return Err(native_error("open IMAP worker token"));
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut container = 0u32;
    let mut bytes = 0;
    let capabilities = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenCapabilities,
            null_mut(),
            0,
            &mut bytes,
        )
    };
    let capability_error = io::Error::last_os_error();
    // A capability-free token has an empty TOKEN_GROUPS result. Query size
    // before allocating so no variable-length Windows result is truncated.
    if capabilities != 0
        || capability_error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
        || bytes < size_of::<u32>() as u32
        || bytes > 65_536
    {
        return Err(io::Error::other(
            "could not inspect IMAP worker capabilities",
        ));
    }
    let mut groups = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenCapabilities,
            groups.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
        || unsafe { *groups.as_ptr().cast::<u32>() } != 0
        || unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenIsAppContainer,
                addr_of(&mut container),
                size_of_val(&container) as u32,
                &mut bytes,
            )
        } == 0
        || container == 0
    {
        return Err(io::Error::other(
            "IMAP worker requires a capability-free AppContainer",
        ));
    }
    verify_lpac(&token)?;
    let mut lockdown = 0u32;
    let mut children = 0u32;
    let mut in_job = 0;
    if unsafe {
        GetProcessMitigationPolicy(
            current,
            ProcessSystemCallDisablePolicy,
            addr_of(&mut lockdown),
            size_of_val(&lockdown),
        )
    } == 0
        || lockdown & 1 == 0
        || unsafe {
            GetProcessMitigationPolicy(
                current,
                ProcessChildProcessPolicy,
                addr_of(&mut children),
                size_of_val(&children),
            )
        } == 0
        || children & 1 == 0
        || unsafe { IsProcessInJob(current, null_mut(), &mut in_job) } == 0
        || in_job == 0
    {
        return Err(io::Error::other(
            "IMAP worker requires Win32k lockdown, child-process restrictions and a Job Object",
        ));
    }
    if let Some(profile) = profile {
        let expected = Package::derive(profile, "Imap")?;
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenAppContainerSid,
                null_mut(),
                0,
                &mut bytes,
            )
        } != 0
            || io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            || bytes < size_of::<TOKEN_APPCONTAINER_INFORMATION>() as u32
            || bytes > 4096
        {
            return Err(native_error("size IMAP AppContainer SID"));
        }
        let mut information = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenAppContainerSid,
                information.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            )
        } == 0
        {
            return Err(native_error("inspect IMAP AppContainer SID"));
        }
        let sid = unsafe {
            (*information
                .as_ptr()
                .cast::<TOKEN_APPCONTAINER_INFORMATION>())
            .TokenAppContainer
        };
        if sid.is_null() || unsafe { EqualSid(sid, expected.0) } == 0 {
            return Err(io::Error::other(
                "IMAP worker identity does not match this profile",
            ));
        }
    }
    Ok(())
}

fn addr_of<T>(value: &mut T) -> *mut c_void {
    std::ptr::from_mut(value).cast()
}

fn verify_lpac(token: &OwnedHandle) -> io::Result<()> {
    // The access decision distinguishes LPAC from ordinary AppContainer tokens
    // without requiring the OS to expose TokenIsLessPrivilegedAppContainer.
    let mut impersonation = null_mut();
    if unsafe {
        DuplicateToken(
            token.as_raw_handle(),
            SecurityIdentification,
            &mut impersonation,
        )
    } == 0
    {
        return Err(native_error("duplicate IMAP token for LPAC access check"));
    }
    let impersonation = unsafe { OwnedHandle::from_raw_handle(impersonation) };
    let descriptor = acl::descriptor("O:SYG:SYD:(A;;0x3;;;WD)(A;;0x1;;;AC)(A;;0x2;;;S-1-15-2-2)")?;
    let mut privileges = PRIVILEGE_SET::default();
    let mut size = size_of_val(&privileges) as u32;
    let mut granted = 0;
    let mut allowed = 0;
    if unsafe {
        AccessCheck(
            descriptor.0,
            impersonation.as_raw_handle(),
            0x0200_0000,
            &GENERIC_MAPPING::default(),
            &mut privileges,
            &mut size,
            &mut granted,
            &mut allowed,
        )
    } == 0
    {
        return Err(native_error("check IMAP LPAC access"));
    }
    if allowed == 0 || granted != 2 {
        return Err(io::Error::other("IMAP worker token must be an LPAC"));
    }
    Ok(())
}
