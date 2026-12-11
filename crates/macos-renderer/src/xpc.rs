use block2::{Block, RcBlock};
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    io,
    os::fd::{AsRawFd, BorrowedFd},
    ptr::{self, NonNull},
};

const SERVICE_NAME: &CStr = c"com.lizardmail.gui.renderer";
pub(super) const INPUT: &CStr = c"input";
pub(super) const OUTPUT: &CStr = c"output";
pub(super) const STATUS: &CStr = c"status";
pub(super) const CANCEL: &CStr = c"cancel";
pub const WORKER_NAME: &str = "lizard-mail-render-worker";

// The XPC APIs are exported by macOS's libSystem.
unsafe extern "C" {
    fn xpc_connection_create(name: *const c_char, queue: *mut c_void) -> *mut c_void;
    pub(super) fn xpc_connection_set_event_handler(
        connection: *mut c_void,
        handler: &Block<dyn Fn(*mut c_void)>,
    );
    pub(super) fn xpc_connection_resume(connection: *mut c_void);
    fn xpc_connection_send_message(connection: *mut c_void, message: *mut c_void);
    fn xpc_connection_cancel(connection: *mut c_void);
    fn xpc_dictionary_create(
        keys: *const *const c_char,
        values: *const *mut c_void,
        count: usize,
    ) -> *mut c_void;
    fn xpc_dictionary_set_fd(dictionary: *mut c_void, key: *const c_char, fd: c_int);
    fn xpc_release(object: *mut c_void);
}

// An owned reference returned by an XPC create function.
struct OwnedObject(NonNull<c_void>);

impl OwnedObject {
    fn as_ptr(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for OwnedObject {
    fn drop(&mut self) {
        // SAFETY: the create function transferred one reference to us.
        unsafe { xpc_release(self.as_ptr()) };
    }
}

/// A request's connection to the bundled renderer supervisor.
pub struct Connection(OwnedObject);

impl Connection {
    pub fn connect(
        input: BorrowedFd<'_>,
        output: BorrowedFd<'_>,
        status: BorrowedFd<'_>,
        cancel: BorrowedFd<'_>,
    ) -> io::Result<Self> {
        // SAFETY: zero entries allow both arrays to be null.
        let request = NonNull::new(unsafe { xpc_dictionary_create(ptr::null(), ptr::null(), 0) })
            .map(OwnedObject)
            .ok_or_else(|| io::Error::other("could not create renderer XPC request"))?;
        // SAFETY: SERVICE_NAME is a NUL-terminated service name. A null queue
        // lets XPC select its default queue.
        let connection =
            NonNull::new(unsafe { xpc_connection_create(SERVICE_NAME.as_ptr(), ptr::null_mut()) })
                .map(OwnedObject)
                .ok_or_else(|| io::Error::other("could not create renderer XPC connection"))?;

        let handler = RcBlock::new(|_event: *mut c_void| {});
        // SAFETY: both objects are live and the descriptors remain valid while
        // XPC copies them into the request. XPC copies the handler block.
        unsafe {
            xpc_connection_set_event_handler(connection.as_ptr(), &handler);
            xpc_connection_resume(connection.as_ptr());
            for (key, pipe) in [
                (INPUT, input),
                (OUTPUT, output),
                (STATUS, status),
                (CANCEL, cancel),
            ] {
                xpc_dictionary_set_fd(request.as_ptr(), key.as_ptr(), pipe.as_raw_fd());
            }
            xpc_connection_send_message(connection.as_ptr(), request.as_ptr());
        }
        Ok(Self(connection))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: the connection stays owned until after cancellation.
        unsafe { xpc_connection_cancel(self.0.as_ptr()) };
    }
}
