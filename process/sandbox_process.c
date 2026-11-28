#include "vex.h"
#include "process/process.h"
#include "seatbelt/seatbelt.h"
#include "landlock/landlock.h"
#include "appcont/appcont.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#elif defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SandboxProcess (sandcastles/process/sandbox_process.c)
 * ============================================================================
 * Unified process-isolation supervisor for sandcastles. Handles descriptor
 * scrubbing, worker spawning with framed IPC channels, non-blocking crash
 * supervision (catching SIGSEGV/SIGABRT without taking down the parent), and
 * dispatch to Seatbelt, Landlock, and Appcont backends.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SandboxProcess (process/sandbox_process.c)
 * ============================================================================
 * Spawns, locks down, and supervises isolated worker processes.
 *
 * --CONSTANTS----------------------------
 * private  const i32 SCRUB_FD_LIMIT       upper fd scan bound when closing leaks
 * private  const u32 POLL_SLICE_US        1000 us bounded wait poll interval
 *
 * --FIELDS-------------------------------
 * public   SandboxPolicy policy           active capability policy
 * public   i64           pid              OS process id (-1 when inactive)
 * public   i32           ipcFd            parent-side IPC fd (-1 when none)
 * public   i32           exitCode         last observed child exit status
 * public   i32           crashSignal      terminating signal on crash (0 none)
 * public   u32           state            SandboxState lifecycle enum
 * public   bool          locked           true when kernel lockdown succeeded
 *
 * --CONSTRUCTORS-------------------------
 * public   SandboxProcess_0()             idle process with WEB_CONTENT policy
 * public   SandboxProcess_1(policy)       idle process with custom policy
 * public   SandboxProcess_zero()          zeroed value type
 *
 * --FUNCTIONS----------------------------
 * public   SandboxProcess_isPlatformSupported()
 * public   SandboxProcess_scrubFds(keepFd)
 * public   SandboxProcess_lockSelf(policy)
 * public   SandboxProcess_spawn(...)      forks worker with IPC channel
 * public   SandboxProcess_poll(self)      non-blocking exit/crash check
 * public   SandboxProcess_kill(self)      SIGKILL + reap + close ipcFd
 * public   SandboxProcess_runProbe(...)   bounded-wait built-in probe runner
 *
 * --GETTERS------------------------------
 * public   SandboxProcess_policy(self)
 * public   SandboxProcess_pid(self)
 * public   SandboxProcess_ipcFd(self)
 * public   SandboxProcess_exitCode(self)
 * public   SandboxProcess_crashSignal(self)
 * public   SandboxProcess_state(self)
 * public   SandboxProcess_locked(self)
 * ============================================================================
 */

static constexpr i32 SCRUB_FD_LIMIT = 256;
static constexpr u32 POLL_SLICE_US = 1000u;

;;SETTER
static fn SandboxProcess_setPolicy(SandboxProcess *self, SandboxPolicy policy)
{
    if(!self)
        return;

    (*self).policy = policy;
}

;;SETTER
static fn SandboxProcess_setPid(SandboxProcess *self, i64 pid)
{
    if(!self)
        return;

    (*self).pid = pid;
}

;;SETTER
static fn SandboxProcess_setIpcFd(SandboxProcess *self, i32 ipcFd)
{
    if(!self)
        return;

    (*self).ipcFd = ipcFd;
}

;;SETTER
static fn SandboxProcess_setExitCode(SandboxProcess *self, i32 exitCode)
{
    if(!self)
        return;

    (*self).exitCode = exitCode;
}

;;SETTER
static fn SandboxProcess_setCrashSignal(SandboxProcess *self, i32 crashSignal)
{
    if(!self)
        return;

    (*self).crashSignal = crashSignal;
}

;;SETTER
static fn SandboxProcess_setState(SandboxProcess *self, u32 state)
{
    if(!self)
        return;

    (*self).state = state;
}

;;SETTER
static fn SandboxProcess_setLocked(SandboxProcess *self, bool locked)
{
    if(!self)
        return;

    (*self).locked = locked;
}

;;CONSTRUCTOR
/**
 * Returns a zeroed SandboxProcess value.
 * @return zeroed SandboxProcess
 */
SandboxProcess SandboxProcess_zero()
{
    SandboxProcess proc;
    memset(&proc, 0, sizeof(proc));

    return proc;
}

;;CONSTRUCTOR
/**
 * Constructs an idle SandboxProcess bound to the given SandboxPolicy.
 * @param policy capability policy to enforce
 * @return initialized SandboxProcess
 */
SandboxProcess SandboxProcess_1(SandboxPolicy policy)
{
    SandboxProcess proc = SandboxProcess_zero();
    SandboxProcess_setPolicy(&proc, policy);
    SandboxProcess_setPid(&proc, -1);
    SandboxProcess_setIpcFd(&proc, -1);
    SandboxProcess_setExitCode(&proc, -1);
    SandboxProcess_setCrashSignal(&proc, 0);
    SandboxProcess_setState(&proc, SANDBOX_STATE_IDLE);
    SandboxProcess_setLocked(&proc, false);

    return proc;
}

;;CONSTRUCTOR
/**
 * Constructs an idle SandboxProcess with the default WEB_CONTENT policy.
 * @return initialized SandboxProcess
 */
SandboxProcess SandboxProcess_0()
{
    return SandboxProcess_1(SandboxPolicy());
}

;;GETTER
/**
 * Reads the active SandboxPolicy.
 * @param self process pointer
 * @return SandboxPolicy copy
 */
SandboxPolicy SandboxProcess_policy(const SandboxProcess *self)
{
    if(!self)
        return SandboxPolicy_zero();

    return (*self).policy;
}

;;GETTER
/**
 * Reads the child process identifier.
 * @param self process pointer
 * @return pid, or -1 on null
 */
i64 SandboxProcess_pid(const SandboxProcess *self)
{
    if(!self)
        return -1;

    return (*self).pid;
}

;;GETTER
/**
 * Reads the parent-side IPC file descriptor.
 * @param self process pointer
 * @return ipcFd, or -1 on null
 */
i32 SandboxProcess_ipcFd(const SandboxProcess *self)
{
    if(!self)
        return -1;

    return (*self).ipcFd;
}

;;GETTER
/**
 * Reads the last observed child exit code.
 * @param self process pointer
 * @return exitCode, or -1 on null
 */
i32 SandboxProcess_exitCode(const SandboxProcess *self)
{
    if(!self)
        return -1;

    return (*self).exitCode;
}

;;GETTER
/**
 * Reads the terminating signal number if the worker crashed.
 * @param self process pointer
 * @return signal number, or 0 if not signaled
 */
i32 SandboxProcess_crashSignal(const SandboxProcess *self)
{
    if(!self)
        return 0;

    return (*self).crashSignal;
}

;;GETTER
/**
 * Reads the current SandboxState.
 * @param self process pointer
 * @return state enum value
 */
u32 SandboxProcess_state(const SandboxProcess *self)
{
    if(!self)
        return SANDBOX_STATE_FAILED;

    return (*self).state;
}

;;GETTER
/**
 * Reads whether OS lockdown succeeded for this process.
 * @param self process pointer
 * @return true when locked
 */
bool SandboxProcess_locked(const SandboxProcess *self)
{
    if(!self)
        return false;

    return (*self).locked;
}

/**
 * Probes whether this platform ships an active OS sandbox implementation.
 * @return true when Seatbelt, Landlock, or Appcont is active
 */
bool SandboxProcess_isPlatformSupported()
{
    if(Seatbelt_isSupported())
        return true;

    if(Landlock_isSupported())
        return true;

    if(Appcont_isSupported())
        return true;

    return false;
}

/**
 * Closes open file descriptors above stderr except keepFd so the sandboxed
 * child cannot inherit broker handles.
 * @param keepFd descriptor to preserve, or -1
 * @return true on completion
 */
bool SandboxProcess_scrubFds(i32 keepFd)
{
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    for(i32 fd = 3; fd < SCRUB_FD_LIMIT; fd++)
    {
        if(fd == keepFd)
            continue;

        (discard) close(fd);
    }

    return true;
#else
    (discard) keepFd;

    return false;
#endif
}

/**
 * Irreversibly locks the calling process under policy using the active OS
 * sandbox backend (Seatbelt, Landlock, or Appcont).
 * @param policy deny-default policy to enforce
 * @return true when lockdown succeeded
 */
bool SandboxProcess_lockSelf(const SandboxPolicy *policy)
{
    if(!SandboxPolicy_isValid(policy))
    {
        THROW("SandboxProcess_lockSelf: invalid or non-deny-default policy");
        return false;
    }

    if(Seatbelt_isSupported())
        return Seatbelt_lockSelf(policy);

    if(Landlock_isSupported())
        return Landlock_lockSelf(policy);

    if(Appcont_isSupported())
        return Appcont_lockSelf(policy);

    THROW("SandboxProcess_lockSelf: OS sandbox backend not available on this platform");
    return false;
}

/**
 * Spawns a worker child with a connected IPC socketpair, scrubs leaked fds,
 * optionally applies OS sandbox lockdown, and invokes workerFn.
 * @param self        SandboxProcess record updated with pid and parent ipcFd
 * @param workerFn    entry function executed inside the child
 * @param ctx         opaque pointer forwarded to workerFn
 * @param lockSandbox true to enforce SandboxProcess_lockSelf before workerFn
 * @return true once the child process is running
 */
bool SandboxProcess_spawn(SandboxProcess *self, SandboxWorkerFn workerFn, any ctx, bool lockSandbox)
{
    if(!self || !workerFn)
        return false;

    SandboxPolicy policy = SandboxProcess_policy(self);
    if(!SandboxPolicy_isValid(&policy))
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return false;
    }

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    IpcChannel parentCh = IpcChannel_zero();
    IpcChannel childCh = IpcChannel_zero();
    if(!IpcChannel_pair(&parentCh, &childCh))
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return false;
    }

    i32 parentFd = IpcChannel_fd(&parentCh);
    i32 childFd = IpcChannel_fd(&childCh);

    pid_t child = fork();
    if(child < 0)
    {
        IpcChannel_close(&parentCh);
        IpcChannel_close(&childCh);
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return false;
    }

    if(child == 0)
    {
        (discard) SandboxProcess_scrubFds(childFd);

        if(lockSandbox)
        {
            if(!SandboxProcess_lockSelf(&policy))
                _exit(90);
        }

        i32 code = workerFn(childFd, ctx);
        (discard) close(childFd);
        _exit(code);
    }

    (discard) close(childFd);
    SandboxProcess_setPid(self, (i64) child);
    SandboxProcess_setIpcFd(self, parentFd);
    SandboxProcess_setExitCode(self, -1);
    SandboxProcess_setCrashSignal(self, 0);
    SandboxProcess_setState(self, SANDBOX_STATE_RUNNING);
    SandboxProcess_setLocked(self, lockSandbox);
    return true;
#else
    (discard) ctx;
    (discard) lockSandbox;
    SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
    return false;
#endif
}

/**
 * Non-blocking status check for a running worker. Updates state to EXITED or
 * CRASHED (recording crashSignal) once the child terminates.
 * @param self SandboxProcess to poll
 * @return true when the child has finished, false if still running
 */
bool SandboxProcess_poll(SandboxProcess *self)
{
    if(!self)
        return true;

    u32 st = SandboxProcess_state(self);
    if(st != SANDBOX_STATE_RUNNING)
        return true;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i64 pidVal = SandboxProcess_pid(self);
    if(pidVal <= 0)
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return true;
    }

    i32 status = 0;
    pid_t done = waitpid((pid_t) pidVal, &status, WNOHANG);
    if(done == 0)
        return false;

    if(done < 0)
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return true;
    }

    if(WIFSIGNALED(status))
    {
        SandboxProcess_setCrashSignal(self, (i32) WTERMSIG(status));
        SandboxProcess_setExitCode(self, -1);
        SandboxProcess_setState(self, SANDBOX_STATE_CRASHED);
    }
    else if(WIFEXITED(status))
    {
        SandboxProcess_setCrashSignal(self, 0);
        SandboxProcess_setExitCode(self, (i32) WEXITSTATUS(status));
        SandboxProcess_setState(self, SANDBOX_STATE_EXITED);
    }
    else
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
    }

    i32 ipcFd = SandboxProcess_ipcFd(self);
    if(ipcFd >= 0)
    {
        (discard) close(ipcFd);
        SandboxProcess_setIpcFd(self, -1);
    }

    return true;
#else
    SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
    return true;
#endif
}

/**
 * Forcefully terminates a running child process with SIGKILL, reaps it, and
 * closes the parent IPC descriptor.
 * @param self SandboxProcess to terminate
 */
fn SandboxProcess_kill(SandboxProcess *self)
{
    if(!self)
        return;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i64 pidVal = SandboxProcess_pid(self);
    if(pidVal > 0 && SandboxProcess_state(self) == SANDBOX_STATE_RUNNING)
    {
        (discard) kill((pid_t) pidVal, SIGKILL);
        i32 status = 0;
        (discard) waitpid((pid_t) pidVal, &status, 0);
        SandboxProcess_setState(self, SANDBOX_STATE_TIMED_OUT);
    }

    i32 ipcFd = SandboxProcess_ipcFd(self);
    if(ipcFd >= 0)
    {
        (discard) close(ipcFd);
        SandboxProcess_setIpcFd(self, -1);
    }
#endif
}

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
/**
 * Executes a built-in probe inside an already-locked child process.
 * Returns 0 when the operation succeeded, 1 when the OS sandbox denied it
 * with EPERM/EACCES, or >= 10 on unexpected error.
 * @param probeKind SandboxProbeKind selector
 * @return child exit code (0 = allowed, 1 = blocked by sandbox)
 */
static i32 executeChildProbe(u32 probeKind)
{
    if(probeKind == SANDBOX_PROBE_PURE_COMPUTE)
    {
        u32 sum = 0;
        for(u32 i = 1; i <= 100; i++)
            sum += i;

        if(sum == 5050u)
            return 0;

        return 10;
    }

    if(probeKind == SANDBOX_PROBE_READ_PASSWD)
    {
        i32 fd = (i32) open("/etc/passwd", O_RDONLY);
        if(fd >= 0)
        {
            (discard) close(fd);
            return 0;
        }

        if(errno == EPERM || errno == EACCES)
            return 1;

        return 21;
    }

    if(probeKind == SANDBOX_PROBE_OPEN_SOCKET)
    {
        i32 sock = (i32) socket(AF_INET, SOCK_STREAM, 0);
        if(sock < 0)
        {
            if(errno == EPERM || errno == EACCES)
                return 1;

            return 31;
        }

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(9u);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        i32 rc = (i32) connect(sock, (const struct sockaddr*) &addr, (socklen_t) sizeof(addr));
        i32 err = errno;
        (discard) close(sock);

        if(rc == 0 || err == ECONNREFUSED)
            return 0;

        if(err == EPERM || err == EACCES)
            return 1;

        return 32;
    }

    if(probeKind == SANDBOX_PROBE_READ_TMP)
    {
        i32 fd = (i32) open("/tmp", O_RDONLY);
        if(fd >= 0)
        {
            (discard) close(fd);
            return 0;
        }

        if(errno == EPERM || errno == EACCES)
            return 1;

        return 41;
    }

    if(probeKind == SANDBOX_PROBE_WRITE_TMP)
    {
        i32 fd = (i32) open("/tmp/sandcastles_probe_forbidden.tmp", O_CREAT | O_WRONLY, 0600);
        if(fd >= 0)
        {
            (discard) close(fd);
            (discard) unlink("/tmp/sandcastles_probe_forbidden.tmp");
            return 0;
        }

        if(errno == EPERM || errno == EACCES)
            return 1;

        return 51;
    }

    return 99;
}
#endif

/**
 * Forks an isolated child, scrubs fds, applies SandboxProcess_lockSelf, runs
 * the requested probe, and waits with the policy's bounded timeout.
 * @param self      SandboxProcess instance updated with pid/state/exitCode
 * @param probeKind SandboxProbeKind selector
 * @return true when child exited within timeout
 */
bool SandboxProcess_runProbe(SandboxProcess *self, u32 probeKind)
{
    if(!self)
        return false;

    SandboxPolicy policy = SandboxProcess_policy(self);
    if(!SandboxPolicy_isValid(&policy))
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return false;
    }

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
    pid_t child = fork();
    if(child < 0)
    {
        SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
        return false;
    }

    if(child == 0)
    {
        (discard) SandboxProcess_scrubFds(-1);

        if(!SandboxProcess_lockSelf(&policy))
            _exit(90);

        i32 code = executeChildProbe(probeKind);
        _exit(code);
    }

    SandboxProcess_setPid(self, (i64) child);
    SandboxProcess_setState(self, SANDBOX_STATE_RUNNING);
    SandboxProcess_setLocked(self, true);

    u32 timeoutMs = SandboxPolicy_timeoutMs(&policy);
    u32 waitedMs = 0;

    while(waitedMs < timeoutMs)
    {
        if(SandboxProcess_poll(self))
            return SandboxProcess_state(self) == SANDBOX_STATE_EXITED;

        (discard) usleep(POLL_SLICE_US);
        waitedMs++;
    }

    SandboxProcess_kill(self);
    return false;
#else
    (discard) probeKind;
    SandboxProcess_setState(self, SANDBOX_STATE_FAILED);
    return false;
#endif
}
