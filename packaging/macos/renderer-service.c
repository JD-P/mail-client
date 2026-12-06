#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>

static int pipe_end(xpc_object_t request, const char *key, int mode) {
    int fd = xpc_dictionary_dup_fd(request, key);
    if (fd < 0) return -1;
    struct stat info;
    int flags = fcntl(fd, F_GETFL);
    if (fd <= STDERR_FILENO || flags < 0 || (flags & O_ACCMODE) != mode ||
        fstat(fd, &info) != 0 || !S_ISFIFO(info.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int start_renderer(pid_t *pid, int input, int output) {
    char executable[PATH_MAX];
    uint32_t size = sizeof(executable);
    if (_NSGetExecutablePath(executable, &size) != 0) return -1;
    char *name = strrchr(executable, '/');
    if (name == NULL) return -1;
    size_t remaining = sizeof(executable) - (size_t)(name + 1 - executable);
    if (strlcpy(name + 1, "lizard-mail-render-worker", remaining) >= remaining)
        return -1;

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return -1;
    posix_spawnattr_t attributes;
    int error = posix_spawnattr_init(&attributes);
    if (error == 0) {
        char *const args[] = { executable, NULL };
        char *const env[] = { "LANG=C.UTF-8", NULL };
        error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
            posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) ||
            posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) ||
            posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) ||
            posix_spawn(pid, executable, &actions, &attributes, args, env);
        posix_spawnattr_destroy(&attributes);
    }
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

static uint8_t wait_for_renderer(pid_t pid, int cancel) {
    const uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 8ULL * NSEC_PER_SEC;
    int status;
    for (;;) {
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        if (done < 0 && errno != EINTR) return 0;
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= deadline) break;
        // Only the supervisor reads this pipe. Closing the GUI's writer
        // ends the job even when the child has yet to produce output.
        struct pollfd cancellation = {.fd = cancel, .events = POLLIN};
        int ready = poll(&cancellation, 1, 1);
        if (ready > 0 || (ready < 0 && errno != EINTR)) break;
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return 0;
}

static void render(xpc_object_t request) {
    int input = pipe_end(request, "input", O_RDONLY);
    int output = pipe_end(request, "output", O_WRONLY);
    int status = pipe_end(request, "status", O_WRONLY);
    int cancel = pipe_end(request, "cancel", O_RDONLY);
    pid_t pid;
    int started = input >= 0 && output >= 0 && status >= 0 && cancel >= 0 &&
        start_renderer(&pid, input, output) == 0;
    if (input >= 0) close(input);
    if (output >= 0) close(output);
    if (status >= 0) {
        // Only this supervisor has the status pipe. A successful frame must
        // come from a child that has already exited and been reaped.
        uint8_t successful = started && wait_for_renderer(pid, cancel);
        while (write(status, &successful, sizeof(successful)) < 0 && errno == EINTR) {}
        close(status);
    }
    if (cancel >= 0) close(cancel);
}

static dispatch_queue_t jobs;

static void accept_peer(xpc_connection_t peer) {
    xpc_connection_set_target_queue(peer, jobs);
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY &&
            xpc_connection_get_euid(peer) == geteuid()) render(event);
    });
    xpc_connection_resume(peer);
}

int main(void) {
    // The GUI may discard a timed-out job while the supervisor reaps the child.
    signal(SIGPIPE, SIG_IGN);
    jobs = dispatch_queue_create("com.lizardmail.gui.renderer.jobs", NULL);
    xpc_main(accept_peer);
}
