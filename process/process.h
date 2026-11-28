#ifndef SANDCASTLES_PROCESS_H
#define SANDCASTLES_PROCESS_H

#include "vex.h"
#include "policy/policy.h"
#include "ipc/ipc.h"

/**
 * Lifecycle state of a sandboxed worker process.
 */
typedef enum SandboxState {
    SANDBOX_STATE_IDLE = 0,
    SANDBOX_STATE_LOCKED = 1,
    SANDBOX_STATE_RUNNING = 2,
    SANDBOX_STATE_EXITED = 3,
    SANDBOX_STATE_TIMED_OUT = 4,
    SANDBOX_STATE_FAILED = 5,
    SANDBOX_STATE_CRASHED = 6,
} SandboxState;

/**
 * Built-in hostile-child probes used to verify OS sandbox enforcement.
 */
typedef enum SandboxProbeKind {
    SANDBOX_PROBE_PURE_COMPUTE = 0,
    SANDBOX_PROBE_READ_PASSWD = 1,
    SANDBOX_PROBE_OPEN_SOCKET = 2,
    SANDBOX_PROBE_READ_TMP = 3,
    SANDBOX_PROBE_WRITE_TMP = 4,
} SandboxProbeKind;

/**
 * Worker entry callback invoked inside a spawned child process.
 * @param ipcFd inherited IPC socket descriptor connected to the parent
 * @param ctx   caller-provided context pointer
 * @return child process exit code
 */
typedef i32 (*SandboxWorkerFn)(i32 ipcFd, any ctx);

;;CLASSNAME("SandboxProcess")
/**
 * Handle and status record for a sandboxed worker process.
 *
 * SandboxPolicy policy - active capability policy
 * i64 pid              - OS process identifier (-1 when inactive)
 * i32 ipcFd            - parent-side IPC descriptor (-1 when none)
 * i32 exitCode         - child exit code after normal completion
 * i32 crashSignal      - terminating OS signal number on crash (0 when none)
 * u32 state            - SandboxState lifecycle enum
 * bool locked          - true once OS sandbox lockdown succeeded
 */
typedef struct SandboxProcess {
    SandboxPolicy policy;
    i64 pid;
    i32 ipcFd;
    i32 exitCode;
    i32 crashSignal;
    u32 state;
    bool locked;
} SandboxProcess;

/**
 * Constructs an idle SandboxProcess with the default WEB_CONTENT policy.
 * @return initialized SandboxProcess
 */
SandboxProcess SandboxProcess_0();

/**
 * Constructs an idle SandboxProcess with the given SandboxPolicy.
 * @param policy capability policy to enforce
 * @return initialized SandboxProcess
 */
SandboxProcess SandboxProcess_1(SandboxPolicy policy);

#define SandboxProcess(...) CONSTRUCTOR_DISPATCH(SandboxProcess, __VA_ARGS__)

/**
 * Returns a zeroed SandboxProcess value.
 * @return zeroed SandboxProcess
 */
SandboxProcess SandboxProcess_zero();

;;GETTER
SandboxPolicy SandboxProcess_policy(const SandboxProcess *self);

;;GETTER
i64 SandboxProcess_pid(const SandboxProcess *self);

;;GETTER
i32 SandboxProcess_ipcFd(const SandboxProcess *self);

;;GETTER
i32 SandboxProcess_exitCode(const SandboxProcess *self);

;;GETTER
i32 SandboxProcess_crashSignal(const SandboxProcess *self);

;;GETTER
u32 SandboxProcess_state(const SandboxProcess *self);

;;GETTER
bool SandboxProcess_locked(const SandboxProcess *self);

/**
 * Probes whether the current platform has a compiled OS sandbox backend.
 * @return true on supported platforms with active enforcement
 */
bool SandboxProcess_isPlatformSupported();

/**
 * Closes open file descriptors above stderr except keepFd.
 * @param keepFd descriptor to preserve, or -1 to close all above stderr
 * @return true on success
 */
bool SandboxProcess_scrubFds(i32 keepFd);

/**
 * Irreversibly locks the calling process under the given SandboxPolicy.
 * @param policy deny-default policy to enforce
 * @return true once kernel enforcement is active
 */
bool SandboxProcess_lockSelf(const SandboxPolicy *policy);

/**
 * Spawns a worker child with a connected IPC socketpair, scrubs leaked fds,
 * optionally applies OS sandbox lockdown, and invokes workerFn.
 * @param self        SandboxProcess record updated with pid and parent ipcFd
 * @param workerFn    entry function executed inside the child
 * @param ctx         opaque pointer forwarded to workerFn
 * @param lockSandbox true to enforce SandboxProcess_lockSelf before workerFn
 * @return true once the child process is running
 */
bool SandboxProcess_spawn(SandboxProcess *self, SandboxWorkerFn workerFn, any ctx, bool lockSandbox);

/**
 * Non-blocking status check for a running worker. Updates state to EXITED or
 * CRASHED (recording crashSignal) once the child terminates.
 * @param self SandboxProcess to poll
 * @return true when the child has finished (exited or crashed), false if still running
 */
bool SandboxProcess_poll(SandboxProcess *self);

/**
 * Forcefully terminates a running child process with SIGKILL and reaps it.
 * @param self SandboxProcess to terminate
 */
fn SandboxProcess_kill(SandboxProcess *self);

/**
 * Spawns an isolated child, locks it down, executes a probe, and waits with
 * the policy's bounded timeout.
 * @param self      SandboxProcess record populated with result state
 * @param probeKind SandboxProbeKind to execute inside the locked child
 * @return true when the child completed cleanly without watchdog failure
 */
bool SandboxProcess_runProbe(SandboxProcess *self, u32 probeKind);

#endif
