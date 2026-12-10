//! Launch the GUI's renderer in an LPAC with only the job's pipe handles.
use crate::{
    core::{Error, Result},
    worker,
};
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io::{self, Read, Write},
    mem::{size_of, size_of_val},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    sync::{mpsc, Mutex},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS, ERROR_INSUFFICIENT_BUFFER, HANDLE,
        HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Networking::WinSock::{WSACleanup, WSAStartup, WSADATA, WSAEACCES, WSASYSCALLFAILURE},
    Security::{
        AccessCheck,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        DuplicateToken, FreeSid, GetTokenInformation,
        Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName},
        SecurityIdentification, TokenCapabilities, TokenIsAppContainer, GENERIC_MAPPING,
        PRIVILEGE_SET, PSID, SECURITY_CAPABILITIES, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_QUERY,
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
            CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentThreadId,
            GetExitCodeProcess, GetProcessMitigationPolicy, InitializeProcThreadAttributeList,
            OpenProcessToken, OpenThread, ProcessDynamicCodePolicy, ProcessSystemCallDisablePolicy,
            ResumeThread, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED,
            CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
            PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
            PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            STARTUPINFOW, THREAD_TERMINATE,
        },
        WindowsProgramming::{
            PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT,
            PROCESS_CREATION_CHILD_PROCESS_RESTRICTED,
        },
        IO::CancelSynchronousIo,
    },
};

const WORKER: &str = "lizard-mail-windows-render-worker.exe";
const CONTAINER: &str = "Lizard.Mail.Renderer";
const WIN32K_LOCKDOWN: u64 = 1 << 28; // PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON
const PROHIBIT_DYNAMIC_CODE: u64 = 1 << 36; // PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON
const MAX_PROBE: u64 = 16_384;

fn native_error(operation: &str) -> Error {
    Error::Resource(format!("{operation}: {}", io::Error::last_os_error()))
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn worker_environment(system_root: &OsStr) -> Result<Vec<u16>> {
    // CreateProcess uses LocalAppData as the base for the container's
    // redirected LocalAppData and temporary directories.
    let local = std::env::var_os("LOCALAPPDATA")
        .ok_or_else(|| Error::Resource("LocalAppData is unavailable".into()))?;
    let temp = Path::new(&local).join("Temp");
    let mut block = Vec::new();
    for (name, value) in [
        ("LOCALAPPDATA=", local.as_os_str()),
        ("SystemRoot=", system_root),
        ("TEMP=", temp.as_os_str()),
        ("TMP=", temp.as_os_str()),
    ] {
        block.extend(name.encode_utf16());
        block.extend(value.encode_wide().chain([0]));
    }
    block.push(0);
    Ok(block)
}

struct RendererSid(PSID);

impl RendererSid {
    fn derive() -> Result<Self> {
        let mut sid = null_mut();
        let status = unsafe {
            DeriveAppContainerSidFromAppContainerName(wide(CONTAINER).as_ptr(), &mut sid)
        };
        if status < 0 || sid.is_null() {
            return Err(Error::Resource(format!(
                "derive renderer SID: {status:#010x}"
            )));
        }
        Ok(Self(sid))
    }

    fn for_launch() -> Result<Self> {
        // Windows looks up the registered per-user profile at process creation.
        // Hold the lock through the first registration so concurrent renders
        // cannot start against a partially created profile.
        static REGISTERED: Mutex<bool> = Mutex::new(false);
        let mut registered = REGISTERED
            .lock()
            .map_err(|_| Error::Resource("lock renderer AppContainer profile".into()))?;
        if !*registered {
            let mut sid = null_mut();
            let status = unsafe {
                CreateAppContainerProfile(
                    wide(CONTAINER).as_ptr(),
                    wide("Lizard Mail Renderer").as_ptr(),
                    wide("Isolated HTML email renderer").as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };
            if !sid.is_null() {
                drop(Self(sid));
            }
            const PROFILE_EXISTS: i32 = (0x8007_0000 | ERROR_ALREADY_EXISTS) as i32;
            if status < 0 && status != PROFILE_EXISTS {
                return Err(Error::Resource(format!(
                    "register renderer AppContainer: {status:#010x}"
                )));
            }
            *registered = true;
        }
        Self::derive()
    }
}

impl Drop for RendererSid {
    fn drop(&mut self) {
        unsafe { FreeSid(self.0) };
    }
}

pub fn renderer_package_sid() -> Result<String> {
    let sid = RendererSid::derive()?;
    let mut string = null_mut();
    if unsafe { ConvertSidToStringSidW(sid.0, &mut string) } == 0 {
        return Err(native_error("format renderer SID"));
    }
    // Windows returns a NUL-terminated string allocated with LocalAlloc.
    let length = (0..)
        .find(|&offset| unsafe { *string.add(offset) } == 0)
        .unwrap();
    let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string, length) });
    unsafe { LocalFree(string.cast()) };
    Ok(result)
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> Result<Self> {
        let mut bytes = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut bytes) };
        if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(native_error("size renderer attributes"));
        }
        let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &mut bytes)
        } == 0
        {
            return Err(native_error("initialize renderer attributes"));
        }
        Ok(Self(buffer))
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    // The values passed here stay in the caller's stack frame until after
    // CreateProcessW and the destruction of the list.
    fn set(&mut self, attribute: u32, value: &impl Sized) -> Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.raw(),
                0,
                attribute as usize,
                std::ptr::from_ref(value).cast::<c_void>(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(native_error(&format!(
                "set renderer launch attribute {attribute:#x}"
            )));
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

fn worker_job() -> Result<OwnedHandle> {
    let handle = unsafe { CreateJobObjectW(null(), null()) };
    if handle.is_null() {
        return Err(native_error("create renderer job"));
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
            PerProcessUserTimeLimit: 40_000_000, // 100 ns units
            ActiveProcessLimit: 1,
            LimitFlags: JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                | JOB_OBJECT_LIMIT_PROCESS_TIME,
            ..Default::default()
        },
        ProcessMemoryLimit: 512 * 1024 * 1024,
        ..Default::default()
    };
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(native_error("set renderer job limits"));
    }
    Ok(job)
}

fn pipe() -> Result<(OwnedHandle, OwnedHandle)> {
    let mut read = null_mut();
    let mut write = null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(native_error("create renderer pipe"));
    }
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

fn include_in_inheritance(handle: &OwnedHandle) -> Result<()> {
    if unsafe {
        SetHandleInformation(
            handle.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(native_error("make the worker pipe handle inheritable"));
    }
    Ok(())
}

fn spawn(
    executable: &Path,
    mode: &str,
    pipe_handles: [HANDLE; 2],
    job: &OwnedHandle,
) -> Result<(OwnedHandle, OwnedHandle)> {
    let exe = wide(executable);
    let mut command: Vec<u16> = std::iter::once(b'"' as u16)
        .chain(executable.as_os_str().encode_wide())
        .chain(format!("\" {mode}").encode_utf16())
        .chain([0])
        .collect();
    let system_root = std::env::var_os("SystemRoot")
        .ok_or_else(|| Error::Resource("SystemRoot is unavailable".into()))?;
    let directory = wide(&system_root);
    let environment = worker_environment(&system_root)?;

    let sid = RendererSid::for_launch()?;
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        ..Default::default()
    };
    let packages = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    let child_process = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let job_handles = [job.as_raw_handle()];
    let mitigation = WIN32K_LOCKDOWN | PROHIBIT_DYNAMIC_CODE;
    let mut attributes = Attributes::new(6)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
    attributes.set(
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        &packages,
    )?;
    attributes.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &mitigation)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &child_process)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &pipe_handles)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &job_handles)?;

    let startup = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: pipe_handles[0],
            hStdOutput: pipe_handles[1],
            hStdError: pipe_handles[1],
            ..Default::default()
        },
        lpAttributeList: attributes.raw(),
    };
    // A console allocation can fail during DLL startup under Win32k lockdown.
    // Detach instead and use the explicitly inherited handles for I/O.
    let mut process = PROCESS_INFORMATION::default();
    if unsafe {
        CreateProcessW(
            exe.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED
                | DETACHED_PROCESS
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut process,
        )
    } == 0
    {
        return Err(native_error("launch AppContainer renderer"));
    }
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        )
    })
}

fn with_worker<T>(
    mode: &str,
    cancellation: Option<&worker::RenderCancellation>,
    exchange: impl FnOnce(File, File) -> Result<T>,
) -> Result<T> {
    worker::check_cancelled(cancellation)?;
    let executable = std::env::current_exe()
        .map_err(|_| Error::Resource("GUI executable path".into()))?
        .with_file_name(WORKER);
    if !executable.is_file() {
        return Err(Error::Resource(
            "Windows GUI renderer executable is missing".into(),
        ));
    }
    let job = worker_job()?;
    let (child_input, host_input) = pipe()?;
    let (host_output, child_output) = pipe()?;
    include_in_inheritance(&child_input)?;
    include_in_inheritance(&child_output)?;
    let (process, thread) = spawn(
        &executable,
        mode,
        [child_input.as_raw_handle(), child_output.as_raw_handle()],
        &job,
    )?;
    drop((child_input, child_output));

    let io_thread = unsafe { OpenThread(THREAD_TERMINATE, 0, GetCurrentThreadId()) };
    if io_thread.is_null() {
        return Err(native_error("open renderer I/O thread for cancellation"));
    }
    let io_thread = unsafe { OwnedHandle::from_raw_handle(io_thread) };
    let deadline = Instant::now() + worker::WALL_LIMIT;
    let (finished, watch) = mpsc::channel::<()>();
    let cancel_worker = cancellation.cloned();
    let supervisor = std::thread::Builder::new()
        .spawn(move || {
            let interrupted = loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero()
                    || cancel_worker
                        .as_ref()
                        .is_some_and(worker::RenderCancellation::is_cancelled)
                {
                    break true;
                }
                let interval = if cancel_worker.is_some() {
                    left.min(worker::CANCEL_POLL_INTERVAL)
                } else {
                    left
                };
                if watch.recv_timeout(interval) != Err(mpsc::RecvTimeoutError::Timeout) {
                    break false;
                }
            };
            drop(job); // Kill any remaining process, including one stuck in pipe I/O.
            if interrupted {
                // A handle inherited by an unrelated process must not hold the
                // GUI's synchronous pipe operation past the worker's deadline.
                loop {
                    unsafe { CancelSynchronousIo(io_thread.as_raw_handle()) };
                    if watch.recv_timeout(Duration::from_millis(2))
                        != Err(mpsc::RecvTimeoutError::Timeout)
                    {
                        break;
                    }
                }
            }
        })
        .map_err(|_| Error::Resource("start renderer watchdog".into()))?;

    let result = (|| {
        if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            return Err(native_error("resume AppContainer renderer"));
        }
        let reply = match exchange(File::from(host_input), File::from(host_output)) {
            Ok(reply) => reply,
            Err(error) => {
                // Include an immediate loader or process failure when the
                // worker closed its pipes before sending a frame.
                let mut code = 0;
                if unsafe { WaitForSingleObject(process.as_raw_handle(), 25) } == WAIT_OBJECT_0
                    && unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } != 0
                    && code >= 0xc000_0000
                {
                    return Err(Error::Resource(format!(
                        "AppContainer renderer exited with {code:#010x}: {error}"
                    )));
                }
                return Err(error);
            }
        };
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u32;
        match unsafe { WaitForSingleObject(process.as_raw_handle(), wait) } {
            WAIT_OBJECT_0 => {}
            WAIT_TIMEOUT => return Err(Error::Budget("worker exit deadline")),
            _ => return Err(native_error("wait for AppContainer renderer")),
        }
        let mut code = 0;
        if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
            return Err(native_error("read AppContainer renderer exit code"));
        }
        if code != 0 {
            return Err(Error::Resource(format!(
                "AppContainer renderer exited with {code:#010x}"
            )));
        }
        Ok(reply)
    })();
    drop(finished);
    let _ = supervisor.join();
    worker::check_cancelled(cancellation)?;
    if Instant::now() >= deadline {
        return Err(Error::Budget("worker deadline"));
    }
    result
}

pub(crate) fn render(
    job: &[u8],
    surface: worker::SurfaceRequest,
    cancellation: Option<&worker::RenderCancellation>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let surface = surface.response(job)?;
    with_worker("", cancellation, |mut input, mut output| {
        worker::send_job(job, |bytes| {
            input
                .write_all(bytes)
                .map_err(|error| Error::Resource(format!("renderer pipe write: {error}")))
        })?;
        drop(input);
        worker::receive_frame(surface, |bytes| {
            output
                .read_exact(bytes)
                .map_err(|error| Error::Resource(format!("renderer pipe read: {error}")))
        })
    })
}

fn verify_lpac(token: &OwnedHandle) -> Result<()> {
    // The user-mode token information API can reject TokenIsLessPrivilegedAppContainer.
    // Test the access decision in memory. All AppContainers get the Everyone grant
    // in the normal pass. The restricted pass must allow only the LPAC-specific bit.
    let mut impersonation = null_mut();
    if unsafe {
        DuplicateToken(
            token.as_raw_handle(),
            SecurityIdentification,
            &mut impersonation,
        )
    } == 0
    {
        return Err(native_error(
            "duplicate renderer token for LPAC access check",
        ));
    }
    let impersonation = unsafe { OwnedHandle::from_raw_handle(impersonation) };
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("O:SYG:SYD:(A;;0x3;;;WD)(A;;0x1;;;AC)(A;;0x2;;;S-1-15-2-2)").as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(native_error("create LPAC access check descriptor"));
    }
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    let mut privileges = PRIVILEGE_SET::default();
    let mut size = size_of_val(&privileges) as u32;
    let mut granted = 0;
    let mut allowed = 0;
    let status = unsafe {
        AccessCheck(
            descriptor,
            impersonation.as_raw_handle(),
            MAXIMUM_ALLOWED,
            &GENERIC_MAPPING::default(),
            &mut privileges,
            &mut size,
            &mut granted,
            &mut allowed,
        )
    };
    let error = (status == 0).then(|| native_error("check renderer LPAC access"));
    unsafe { LocalFree(descriptor.cast()) };
    if let Some(error) = error {
        return Err(error);
    }
    if allowed == 0 || granted != 2 {
        return Err(Error::Resource("renderer token is not an LPAC".into()));
    }
    Ok(())
}

pub(crate) fn verify_sandbox() -> Result<()> {
    let current = unsafe { GetCurrentProcess() };
    let mut token = null_mut();
    if unsafe { OpenProcessToken(current, TOKEN_QUERY | TOKEN_DUPLICATE, &mut token) } == 0 {
        return Err(native_error("open renderer token"));
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut container = 0u32;
    let mut caps = TOKEN_GROUPS::default();
    let mut bytes = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&mut container as *mut u32).cast(),
            size_of_val(&container) as u32,
            &mut bytes,
        ) == 0
            || container == 0
            || GetTokenInformation(
                token.as_raw_handle(),
                TokenCapabilities,
                (&mut caps as *mut TOKEN_GROUPS).cast(),
                size_of_val(&caps) as u32,
                &mut bytes,
            ) == 0
            || caps.GroupCount != 0
    } {
        return Err(Error::Resource(
            "renderer requires an AppContainer with zero capabilities".into(),
        ));
    }
    verify_lpac(&token)?;
    let mut lockdown = 0u32;
    let mut dynamic_code = 0u32;
    let mut in_job = 0;
    if unsafe {
        GetProcessMitigationPolicy(
            current, ProcessSystemCallDisablePolicy, (&mut lockdown as *mut u32).cast(),
            size_of_val(&lockdown),
        ) == 0
            || lockdown & 1 == 0 // DisallowWin32kSystemCalls
            || GetProcessMitigationPolicy(
                current,
                ProcessDynamicCodePolicy,
                (&mut dynamic_code as *mut u32).cast(),
                size_of_val(&dynamic_code),
            ) == 0
            || dynamic_code & 1 == 0 // ProhibitDynamicCode
            || IsProcessInJob(current, null_mut(), &mut in_job) == 0
            || in_job == 0
    } {
        return Err(Error::Resource(
            "renderer requires Win32k lockdown, dynamic-code prohibition and a Job Object".into(),
        ));
    }
    Ok(())
}

pub fn renderer_probe(private_file: &Path) -> Result<()> {
    if File::open(private_file).is_err() {
        return Err(Error::Resource(
            "the GUI could not open its private probe file".into(),
        ));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|error| Error::Resource(format!("bind loopback probe: {error}")))?;
    let address = listener
        .local_addr()
        .map_err(|error| Error::Resource(format!("read loopback probe address: {error}")))?;
    TcpStream::connect_timeout(&address, Duration::from_secs(1))
        .map_err(|error| Error::Resource(format!("connect to control loopback socket: {error}")))?;
    let packet = serde_json::to_vec(&(private_file, address))
        .map_err(|_| Error::Invalid("renderer probe parameters"))?;
    if packet.len() as u64 > MAX_PROBE {
        return Err(Error::Budget("renderer probe parameters"));
    }
    with_worker("--sandbox-probe", None, |mut input, mut output| {
        worker::send_job(&packet, |bytes| {
            input
                .write_all(bytes)
                .map_err(|_| Error::Resource("write renderer probe".into()))
        })?;
        drop(input);
        let mut check = [0; 5];
        output
            .read_exact(&mut check)
            .map_err(|_| Error::Resource("read renderer probe".into()))?;
        let file_denied = check[0] == 1;
        let network_status = i32::from_le_bytes(check[1..].try_into().unwrap());
        if !file_denied || !matches!(network_status, WSAEACCES | WSASYSCALLFAILURE) {
            return Err(Error::Resource(format!(
                "AppContainer probe: file denied={file_denied}, Winsock status={network_status}"
            )));
        }
        Ok(())
    })?;
    let cancellation = worker::RenderCancellation::default();
    let started = Instant::now();
    let cancelled = with_worker(
        "--sandbox-probe",
        Some(&cancellation),
        |_input, mut output| {
            cancellation.cancel();
            output
                .read_exact(&mut [0])
                .map_err(|_| Error::Resource("cancelled renderer pipe closed".into()))
        },
    );
    if !matches!(cancelled, Err(Error::Resource(reason)) if reason == "renderer cancelled")
        || started.elapsed() >= worker::WALL_LIMIT / 2
    {
        return Err(Error::Resource(
            "cancelled renderer did not exit promptly".into(),
        ));
    }

    let stalled = with_worker("--sandbox-probe", None, |_input, mut output| {
        output
            .read_exact(&mut [0])
            .map_err(|_| Error::Resource("stalled renderer pipe closed".into()))
    });
    if matches!(stalled, Err(Error::Budget("worker deadline"))) {
        Ok(())
    } else {
        Err(Error::Resource(
            "renderer watchdog did not end the stalled job".into(),
        ))
    }
}

pub fn run_renderer_probe() -> std::result::Result<(), Box<dyn std::error::Error>> {
    verify_sandbox()?;
    let mut stdin = io::stdin().lock();
    let mut size = [0; 8];
    stdin.read_exact(&mut size)?;
    let size = u64::from_le_bytes(size);
    if size > MAX_PROBE {
        return Err("renderer probe is too large".into());
    }
    let mut packet = vec![0; size as usize];
    stdin.read_exact(&mut packet)?;
    let (file, address): (std::path::PathBuf, SocketAddr) = serde_json::from_slice(&packet)?;
    if !address.ip().is_loopback() {
        return Err("renderer probe requires a loopback address".into());
    }
    let file_denied = File::open(&file)
        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        && std::fs::OpenOptions::new()
            .write(true)
            .open(file)
            .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied);
    // From inside an LPAC even Winsock startup can be denied. Rust's socket
    // API panics in that case, so inspect the startup status directly first.
    let mut data = WSADATA::default();
    let startup = unsafe { WSAStartup(0x0202, &mut data) };
    let network_status = if startup == 0 {
        let result = TcpStream::connect_timeout(&address, Duration::from_secs(1));
        unsafe { WSACleanup() };
        match result {
            Ok(_) => 0,
            Err(error) if error.raw_os_error() == Some(WSASYSCALLFAILURE) => -1,
            Err(error) => error.raw_os_error().unwrap_or(-1),
        }
    } else {
        startup
    };
    let mut reply = io::stdout().lock();
    reply.write_all(&[u8::from(file_denied)])?;
    reply.write_all(&network_status.to_le_bytes())?;
    reply.flush()?;
    Ok(())
}
