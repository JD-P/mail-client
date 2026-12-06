#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <sandbox.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include <xpc/xpc.h>

#define SERVICE_NAME "com.lizardmail.gui.renderer"

// XPC carries only anonymous pipe endpoints. Requests and replies use the
// existing bounded renderer protocol on the pipes.
void *lizard_renderer_start(int input, int output, int status, int cancel) {
    xpc_object_t request = xpc_dictionary_create(NULL, NULL, 0);
    if (request == NULL) return NULL;
    xpc_connection_t connection = xpc_connection_create(SERVICE_NAME, NULL);
    if (connection == NULL) {
        xpc_release(request);
        return NULL;
    }
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        (void)event;
    });
    xpc_connection_resume(connection);
    xpc_dictionary_set_fd(request, "input", input);
    xpc_dictionary_set_fd(request, "output", output);
    xpc_dictionary_set_fd(request, "status", status);
    xpc_dictionary_set_fd(request, "cancel", cancel);
    xpc_connection_send_message(connection, request);
    xpc_release(request);
    return connection;
}

void lizard_renderer_disconnect(void *connection) {
    xpc_connection_cancel(connection);
    xpc_release(connection);
}

int lizard_renderer_worker_limits(void) {
    // The shared cache and the executable already occupy address space before
    // main. Budget a fixed amount of growth over the initial mapping.
    mach_task_basic_info_data_t task = {0};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&task,
                  &count) != KERN_SUCCESS) return -1;
    const rlim_t growth = 512ULL * 1024 * 1024;
    if (task.virtual_size >= RLIM_INFINITY - growth) return -1;
    const rlim_t memory = task.virtual_size + growth;
    const struct rlimit address_space = {memory, memory};
    const struct rlimit cpu = {3, 4};
    const struct rlimit none = {0, 0};
    if (getuid() == 0 ||
        setrlimit(RLIMIT_AS, &address_space) != 0 ||
        setrlimit(RLIMIT_CPU, &cpu) != 0 ||
        setrlimit(RLIMIT_CORE, &none) != 0 ||
        setrlimit(RLIMIT_NPROC, &none) != 0) return -1;
    return 0;
}

int lizard_renderer_enter_sandbox(void) {
    // Seatbelt installs a single process policy. Apply it after loading
    // approved fonts and before reading a render job.
    static const char profile[] =
        "(version 1)"
        "(deny default)"
        "(allow sysctl-read"
        " (sysctl-name-prefix \"hw.optional.\")"
        " (sysctl-name \"hw.activecpu\")"
        " (sysctl-name \"hw.ncpu\")"
        " (sysctl-name \"hw.logicalcpu\")"
        " (sysctl-name \"hw.logicalcpu_max\")"
        " (sysctl-name \"hw.physicalcpu\")"
        " (sysctl-name \"hw.pagesize\"))";
    char *error = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    int result = sandbox_init(profile, 0, &error);
    if (error != NULL) sandbox_free_error(error);
#pragma clang diagnostic pop
    if (result != 0) return -1;

    // /dev/null is available to the launcher. Fail closed if the inner policy
    // cannot deny even this harmless file open.
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        close(fd);
        return -1;
    }
    if (errno != EPERM && errno != EACCES) return -1;

    // Sandbox implementations can permit creating a socket while denying
    // its use. An outbound connect to loopback port zero sends no content.
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return (errno == EPERM || errno == EACCES) ? 0 : -1;
    const struct sockaddr_in loopback = {
        .sin_len = sizeof(loopback),
        .sin_family = AF_INET,
        .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
    };
    int connected = connect(fd, (const struct sockaddr *)&loopback, sizeof(loopback));
    int network_denied = connected < 0 && (errno == EPERM || errno == EACCES);
    close(fd);
    return network_denied ? 0 : -1;
}
