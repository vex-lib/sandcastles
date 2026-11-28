#include "vex.h"
#include "sandcastles.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SandcastlesTest (sandcastles/test/sandcastles_test.c)
 * ============================================================================
 * Automated test suite and live permission-matrix verifier for sandcastles.
 * Verifies SandboxPolicy presets, per-repo MemoryArena lifecycle, guarded
 * SecureMemoryPool/SecureMemoryArena generational handles and quarantine,
 * SecureFile openat/O_NOFOLLOW symlink defense, framed IPC + SCM_RIGHTS fd
 * passing, SIGSEGV worker crash isolation, OS backend probes, and Seatbelt.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SandcastlesTest (test/sandcastles_test.c)
 * ============================================================================
 * Single-file automated test harness for sandcastles.
 *
 * --FUNCTIONS----------------------------
 * private  verifyProbe(...)               runs one probe and prints verdict
 * private  crashWorker(...)               child worker that triggers SIGSEGV
 * private  guardSmashWorker(...)          child worker that writes PROT_NONE guard
 * private  testPolicyPresets()            checks deny-default presets
 * private  testArenaLifecycle()           checks Sandcastles_arena alloc/free
 * private  testSecureMemoryPool()         checks guard pages, handles, quarantine
 * private  testOomStorm()                 checks 64 KiB capped OOM refusal
 * private  testGuardPageSmash()           checks PROT_NONE guard traps in child
 * private  testQuarantineRecycle()        checks 16-slot quarantine + stale gen
 * private  testSecureFile()               checks openat + O_NOFOLLOW symlink block
 * private  testIpcAndFdPassing()          checks framed IPC + SCM_RIGHTS
 * private  testCrashIsolation()           verifies child SIGSEGV spares parent
 * private  testOsBackends()               checks Seatbelt/Landlock/Appcont probes
 * private  testPermissionMatrix()         verifies Seatbelt across 3 profiles
 * public   main()                         runs all test cases
 * ============================================================================
 */

/**
 * Runs one probe under policy, prints whether the kernel allowed or blocked
 * it, and verifies it matches expectAllowed.
 * @param profileName   human-readable profile label
 * @param probeName     human-readable probe label
 * @param policy        SandboxPolicy to enforce
 * @param probeKind     SandboxProbeKind selector
 * @param expectAllowed true if the probe must succeed, false if EPERM expected
 * @return true when observed kernel verdict matches expectAllowed
 */
static bool verifyProbe(string profileName, string probeName, SandboxPolicy policy, u32 probeKind, bool expectAllowed)
{
    SandboxProcess proc = SandboxProcess(policy);
    if(!SandboxProcess_runProbe(&proc, probeKind))
        return false;

    i32 code = SandboxProcess_exitCode(&proc);
    bool allowed = (code == 0);
    bool blocked = (code == 1);

    if(!allowed && !blocked)
    {
        fprint(stderr, "  [", profileName, "] ", probeName, " => UNEXPECTED code=", code);
        return false;
    }

    print("  [", profileName, "] ", probeName, " => ", allowed ? "ALLOWED" : "BLOCKED (EPERM)");

    return allowed == expectAllowed;
}

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
;;SEGFAULT("intentional SIGSEGV to verify parent crash isolation")
/**
 * Worker callback that notifies the parent via IPC and intentionally raises
 * SIGSEGV to verify parent crash isolation.
 * @param ipcFd inherited IPC descriptor
 * @param ctx   unused
 * @return never returns normally
 */
static i32 crashWorker(i32 ipcFd, any ctx)
{
    (discard) ctx;
    IpcChannel ch = IpcChannel_fromFd(ipcFd);
    u32 marker = 0x5151u;
    (discard) IpcChannel_send(&ch, 7u, &marker, (u32) sizeof(marker), 500u);
    (discard) raise(SIGSEGV);

    return 0;
}

;;SEGFAULT("intentional write past 1-page arena into trailing PROT_NONE guard page")
/**
 * Worker callback that allocates a 1-page SecureMemoryPool/SecureMemoryArena,
 * notifies the parent via IPC, and writes one byte past the end of the usable
 * page straight into the trailing PROT_NONE guard page.
 * @param ipcFd inherited IPC descriptor
 * @param ctx   unused
 * @return never returns normally
 */
static i32 guardSmashWorker(i32 ipcFd, any ctx)
{
    (discard) ctx;
    SecureMemoryPool *pool = SecureMemoryPool(1);
    if(!pool)
        return 2;

    SecureMemoryArena *arena = SecureMemoryArena(pool, 1);
    if(!arena)
    {
        SecureMemoryPool_destroy(pool);
        return 3;
    }

    SecureHandle h = SecureMemoryArena_alloc(arena, 1u, 32);
    u8 *base = (u8*) SecureMemoryArena_resolve(arena, h);
    if(!base)
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return 4;
    }

    IpcChannel ch = IpcChannel_fromFd(ipcFd);
    u32 marker = 0x604Du;
    (discard) IpcChannel_send(&ch, 8u, &marker, (u32) sizeof(marker), 500u);

    auto guardByte = (volatile u8*) (base + MEMORY_PAGE_SIZE);
    *guardByte = 0x41u;

    SecureMemoryArena_destroy(arena);
    SecureMemoryPool_destroy(pool);
    return 0;
}
#endif

;;TEST
/**
 * Verifies built-in SandboxPolicy presets and fail-closed validation.
 * @return true when all policy assertions pass
 */
static bool testPolicyPresets()
{
    SandboxPolicy web = SandboxPolicy();
    if(!SandboxPolicy_isValid(&web))
        return false;

    if(SandboxPolicy_profile(&web) != SANDBOX_PROFILE_WEB_CONTENT)
        return false;

    SandboxPolicy img = SandboxPolicy(SANDBOX_PROFILE_IMAGE_DECODER);
    if(SandboxPolicy_maxPages(&img) == 0)
        return false;

    SandboxPolicy req = SandboxPolicy(SANDBOX_PROFILE_REQUEST_SERVER);
    if((SandboxPolicy_capabilities(&req) & SANDBOX_CAP_NET_OUTBOUND) == 0)
        return false;

    SandboxPolicy bad = SandboxPolicy_zero();
    if(SandboxPolicy_isValid(&bad))
        return false;

    return true;
}

;;TEST
/**
 * Verifies Sandcastles_arena allocation and shutdown through re's MemoryPool.
 * @return true on clean allocation and teardown
 */
static bool testArenaLifecycle()
{
    MemoryArena *arena = Sandcastles_arena();
    if(!arena)
        return false;

    any block = Memory_alloc(1, arena, 64);
    if(!block)
        return false;

    MemoryArena_free(arena, block);
    Sandcastles_arenaShutdown();

    return true;
}

;;TEST
/**
 * Verifies SecureMemoryPool, SecureMemoryArena, generational SecureHandle
 * UAF rejection, zero-on-free quarantine, and hard page-budget enforcement.
 * @return true when all secure-memory invariants pass
 */
static bool testSecureMemoryPool()
{
    SecureMemoryPool *pool = SecureMemoryPool(4);
    if(!pool)
        return false;

    SecureMemoryArena *tabA = SecureMemoryArena(pool, 2);
    SecureMemoryArena *tabB = SecureMemoryArena(pool, 2);
    if(!tabA || !tabB)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureMemoryArena *tabOverflow = SecureMemoryArena(pool, 1);
    if(tabOverflow)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    if(SecureMemoryPool_exhaustionCount(pool) != 1u)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureHandle h = SecureMemoryArena_alloc(tabA, 1, 64);
    if(!SecureHandle_isValid(h))
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    u8 *ptr = (u8*) SecureMemoryArena_resolve(tabA, h);
    if(!ptr || (((pointer) ptr) & MEMORY_ALIGN_MASK) != 0)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    ptr[0] = 0xAAu;
    if(!SecureMemoryArena_free(tabA, h))
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    if(SecureMemoryArena_resolve(tabA, h) != nullptr)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    if(SecureMemoryArena_free(tabA, h))
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    if(SecureMemoryArena_quarantineCount(tabA) != 1u)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureMemoryArena_destroy(tabA);
    SecureMemoryArena_destroy(tabB);
    SecureMemoryPool_destroy(pool);
    Sandcastles_arenaShutdown();

    return true;
}

;;TEST
/**
 * Hammers a tiny 4-page (64 KiB) SecureMemoryPool and 1-page (16 KiB)
 * SecureMemoryArena past their hard byte ceiling and verifies graceful nullptr
 * refusal without crashing or corrupting earlier live allocations.
 * @return true when OOM refusals are counted and prior data stays intact
 */
static bool testOomStorm()
{
    SecureMemoryPool *pool = SecureMemoryPool(4);
    if(!pool)
        return false;

    SecureMemoryArena *arena = SecureMemoryArena(pool, 1);
    if(!arena)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureHandle canary = SecureMemoryArena_alloc(arena, 1u, 64);
    u8 *canaryPtr = (u8*) SecureMemoryArena_resolve(arena, canary);
    if(!canaryPtr)
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return false;
    }

    canaryPtr[0] = 0xC4u;
    canaryPtr[63] = 0x5Au;

    u32 refused = 0u;
    for(u32 i = 0u; i < 64u; i++)
    {
        SecureHandle h = SecureMemoryArena_alloc(arena, 2u, 1024);
        if(!SecureHandle_isValid(h))
            refused++;
    }

    u8 *canaryAfter = (u8*) SecureMemoryArena_resolve(arena, canary);
    bool ok = (refused > 0u)
        && (SecureMemoryArena_exhaustionCount(arena) == (u64) refused)
        && (canaryAfter == canaryPtr)
        && (canaryAfter[0] == 0xC4u)
        && (canaryAfter[63] == 0x5Au);

    SecureMemoryArena_destroy(arena);
    SecureMemoryPool_destroy(pool);

    return ok;
}

;;TEST
/**
 * Spawns guardSmashWorker in a disposable child process and verifies that
 * writing one byte past a 1-page arena into the trailing PROT_NONE guard page
 * triggers a hardware memory fault (SIGSEGV or SIGBUS on macOS) without
 * harming the parent process.
 * @return true when the child is terminated by the guard-page fault
 */
static bool testGuardPageSmash()
{
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    SandboxPolicy web = SandboxPolicy(SANDBOX_PROFILE_WEB_CONTENT);
    SandboxProcess proc = SandboxProcess(web);

    if(!SandboxProcess_spawn(&proc, guardSmashWorker, nullptr, false))
        return false;

    IpcChannel ch = IpcChannel_fromFd(SandboxProcess_ipcFd(&proc));
    u32 tag = 0u;
    u32 len = 0u;
    u32 marker = 0u;
    if(!IpcChannel_recv(&ch, &tag, &marker, (u32) sizeof(marker), &len, 1000u))
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    if(tag != 8u || marker != 0x604Du)
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    bool done = false;
    for(u32 i = 0u; i < 1000u; i++)
    {
        if(SandboxProcess_poll(&proc))
        {
            done = true;
            break;
        }

        (discard) usleep(1000u);
    }

    if(!done)
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    i32 sig = SandboxProcess_crashSignal(&proc);
    bool isFault = (sig == SIGSEGV || sig == SIGBUS);

    return SandboxProcess_state(&proc) == SANDBOX_STATE_CRASHED && isFault;
#else
    return true;
#endif
}

;;TEST
/**
 * Fills the 16-slot FIFO quarantine ring to force slot 0 to recycle, then
 * verifies that the recycled bytes were zeroed on free and that the original
 * stale handle still fails resolve() and free() because its generation bumped.
 * @return true when quarantine cooldown, zeroing, and stale rejection all hold
 */
static bool testQuarantineRecycle()
{
    SecureMemoryPool *pool = SecureMemoryPool(2);
    if(!pool)
        return false;

    SecureMemoryArena *arena = SecureMemoryArena(pool, 1);
    if(!arena)
    {
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureHandle h0 = SecureMemoryArena_alloc(arena, 1u, 64);
    u8 *p0 = (u8*) SecureMemoryArena_resolve(arena, h0);
    if(!p0)
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return false;
    }

    p0[0] = 0xDEu;
    p0[1] = 0xADu;
    p0[2] = 0xBEu;
    p0[3] = 0xEFu;

    if(!SecureMemoryArena_free(arena, h0))
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return false;
    }

    for(u32 i = 0u; i < 15u; i++)
    {
        SecureHandle tmp = SecureMemoryArena_alloc(arena, 1u, 64);
        if(!SecureHandle_isValid(tmp) || !SecureMemoryArena_free(arena, tmp))
        {
            SecureMemoryArena_destroy(arena);
            SecureMemoryPool_destroy(pool);
            return false;
        }
    }

    if(SecureMemoryArena_quarantineCount(arena) != 16u)
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return false;
    }

    SecureHandle hRecycled = SecureMemoryArena_alloc(arena, 2u, 64);
    u8 *pRecycled = (u8*) SecureMemoryArena_resolve(arena, hRecycled);
    if(!pRecycled)
    {
        SecureMemoryArena_destroy(arena);
        SecureMemoryPool_destroy(pool);
        return false;
    }

    bool wiped = (pRecycled == p0)
        && (pRecycled[0] == 0u)
        && (pRecycled[1] == 0u)
        && (pRecycled[2] == 0u)
        && (pRecycled[3] == 0u);
    bool staleBlocked = (SecureMemoryArena_resolve(arena, h0) == nullptr)
        && !SecureMemoryArena_free(arena, h0);
    bool newStillLive = (SecureMemoryArena_resolve(arena, hRecycled) == pRecycled);

    SecureMemoryArena_destroy(arena);
    SecureMemoryPool_destroy(pool);

    return wiped && staleBlocked && newStillLive;
}

;;TEST
/**
 * Verifies SecureFile rejects unauthorized paths, traversal, write mode, and
 * symlinks inside /tmp pointing outside (/etc/passwd) via O_NOFOLLOW.
 * @return true when policy gates behave fail-closed
 */
static bool testSecureFile()
{
    SandboxPolicy web = SandboxPolicy(SANDBOX_PROFILE_WEB_CONTENT);

    SecureFile deniedPasswd = SecureFile_open(&web, "/etc/passwd", SECURE_FILE_READ);
    if(SecureFile_isOpen(&deniedPasswd))
        return false;

    SecureFile deniedTrav = SecureFile_open(&web, "/tmp/../etc/passwd", SECURE_FILE_READ);
    if(SecureFile_isOpen(&deniedTrav))
        return false;

    SecureFile deniedWrite = SecureFile_open(&web, "/tmp/x", SECURE_FILE_WRITE);
    if(SecureFile_isOpen(&deniedWrite))
        return false;

    SandboxPolicy tmpPolicy = SandboxPolicy(SANDBOX_PROFILE_CUSTOM);
    SandboxPolicy_setCapabilities(&tmpPolicy, SANDBOX_CAP_FS_READ_TMP);

    SecureFile deniedEtc = SecureFile_open(&tmpPolicy, "/etc/passwd", SECURE_FILE_READ);
    if(SecureFile_isOpen(&deniedEtc))
        return false;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    string linkPath = "/tmp/sandcastles_symlink_trap";
    (discard) unlink(linkPath);
    if(symlink("/etc/passwd", linkPath) == 0)
    {
        SecureFile deniedSymlink = SecureFile_open(&tmpPolicy, linkPath, SECURE_FILE_READ);
        (discard) unlink(linkPath);
        if(SecureFile_isOpen(&deniedSymlink))
        {
            SecureFile_close(&deniedSymlink);
            return false;
        }
    }
#endif

    return true;
}

;;TEST
/**
 * Verifies framed IpcChannel send/recv and SCM_RIGHTS fd passing.
 * @return true when both framed payload and passed fd work end-to-end
 */
static bool testIpcAndFdPassing()
{
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    IpcChannel parentCh = IpcChannel_zero();
    IpcChannel childCh = IpcChannel_zero();
    if(!IpcChannel_pair(&parentCh, &childCh))
        return false;

    u8 msgOut[4];
    msgOut[0] = 'e';
    msgOut[1] = 'l';
    msgOut[2] = 'r';
    msgOut[3] = 'o';

    if(!IpcChannel_send(&parentCh, 42u, msgOut, 4u, 500u))
    {
        IpcChannel_close(&parentCh);
        IpcChannel_close(&childCh);
        return false;
    }

    u32 tag = 0u;
    u32 len = 0u;
    u8 msgIn[8];
    memset(msgIn, 0, sizeof(msgIn));

    if(!IpcChannel_recv(&childCh, &tag, msgIn, 8u, &len, 500u))
    {
        IpcChannel_close(&parentCh);
        IpcChannel_close(&childCh);
        return false;
    }

    if(tag != 42u || len != 4u || msgIn[0] != 'e' || msgIn[3] != 'o')
    {
        IpcChannel_close(&parentCh);
        IpcChannel_close(&childCh);
        return false;
    }

    i32 pipeFds[2];
    if(pipe(pipeFds) != 0)
    {
        IpcChannel_close(&parentCh);
        IpcChannel_close(&childCh);
        return false;
    }

    u8 pipeByte = 0x7Au;
    (discard) write(pipeFds[1], &pipeByte, 1);

    bool sent = IpcChannel_sendFd(&parentCh, pipeFds[0], 99u, 500u);
    (discard) close(pipeFds[0]);
    (discard) close(pipeFds[1]);

    i32 recvFd = -1;
    u32 fdTag = 0u;
    bool got = sent && IpcChannel_recvFd(&childCh, &recvFd, &fdTag, 500u);

    IpcChannel_close(&parentCh);
    IpcChannel_close(&childCh);

    if(!got || recvFd < 0 || fdTag != 99u)
    {
        if(recvFd >= 0)
            (discard) close(recvFd);

        return false;
    }

    SecureFile brokered = SecureFile_fromFd(recvFd, SECURE_FILE_READ);
    u8 outByte = 0u;
    bytes n = SecureFile_read(&brokered, &outByte, 1);
    SecureFile_close(&brokered);

    return n == 1 && outByte == 0x7Au;
#else
    return true;
#endif
}

;;TEST
/**
 * Spawns a worker child that intentionally triggers SIGSEGV and verifies that
 * SandboxProcess_poll catches SANDBOX_STATE_CRASHED while the parent lives.
 * @return true when child crash is cleanly isolated and reported
 */
static bool testCrashIsolation()
{
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    SandboxPolicy web = SandboxPolicy(SANDBOX_PROFILE_WEB_CONTENT);
    SandboxProcess proc = SandboxProcess(web);

    if(!SandboxProcess_spawn(&proc, crashWorker, nullptr, false))
        return false;

    IpcChannel ch = IpcChannel_fromFd(SandboxProcess_ipcFd(&proc));
    u32 tag = 0u;
    u32 len = 0u;
    u32 marker = 0u;
    if(!IpcChannel_recv(&ch, &tag, &marker, (u32) sizeof(marker), &len, 1000u))
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    if(tag != 7u || marker != 0x5151u)
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    bool done = false;
    for(u32 i = 0u; i < 1000u; i++)
    {
        if(SandboxProcess_poll(&proc))
        {
            done = true;
            break;
        }

        (discard) usleep(1000u);
    }

    if(!done)
    {
        SandboxProcess_kill(&proc);
        return false;
    }

    return SandboxProcess_state(&proc) == SANDBOX_STATE_CRASHED && SandboxProcess_crashSignal(&proc) == SIGSEGV;
#else
    return true;
#endif
}

;;TEST
/**
 * Verifies OS backend availability probes align with the active platform.
 * @return true when backend probe matches platform support
 */
static bool testOsBackends()
{
    bool anyBackend = Seatbelt_isSupported() || Landlock_isSupported() || Appcont_isSupported();
    return anyBackend == SandboxProcess_isPlatformSupported();
}

;;TEST
/**
 * Runs a live macOS Seatbelt permission matrix across WEB_CONTENT,
 * REQUEST_SERVER, and CUSTOM + FS_READ_TMP profiles.
 * @return true when every kernel verdict matches policy
 */
static bool testPermissionMatrix()
{
    if(!SandboxProcess_isPlatformSupported())
        return true;

    print("sandcastles live permission matrix:");

    SandboxPolicy web = SandboxPolicy(SANDBOX_PROFILE_WEB_CONTENT);
    if(!verifyProbe("WEB_CONTENT", "pure compute", web, SANDBOX_PROBE_PURE_COMPUTE, true))
        return false;

    if(!verifyProbe("WEB_CONTENT", "open /etc/passwd", web, SANDBOX_PROBE_READ_PASSWD, false))
        return false;

    if(!verifyProbe("WEB_CONTENT", "open /tmp (read)", web, SANDBOX_PROBE_READ_TMP, false))
        return false;

    if(!verifyProbe("WEB_CONTENT", "open /tmp (write)", web, SANDBOX_PROBE_WRITE_TMP, false))
        return false;

    if(!verifyProbe("WEB_CONTENT", "socket AF_INET", web, SANDBOX_PROBE_OPEN_SOCKET, false))
        return false;

    SandboxPolicy req = SandboxPolicy(SANDBOX_PROFILE_REQUEST_SERVER);
    if(!verifyProbe("REQUEST_SERVER", "open /etc/passwd", req, SANDBOX_PROBE_READ_PASSWD, false))
        return false;

    if(!verifyProbe("REQUEST_SERVER", "socket AF_INET", req, SANDBOX_PROBE_OPEN_SOCKET, true))
        return false;

    SandboxPolicy tmpPolicy = SandboxPolicy(SANDBOX_PROFILE_CUSTOM);
    SandboxPolicy_setCapabilities(&tmpPolicy, SANDBOX_CAP_FS_READ_TMP);
    if(!verifyProbe("CUSTOM+TMP", "open /etc/passwd", tmpPolicy, SANDBOX_PROBE_READ_PASSWD, false))
        return false;

    if(!verifyProbe("CUSTOM+TMP", "open /tmp (read)", tmpPolicy, SANDBOX_PROBE_READ_TMP, true))
        return false;

    if(!verifyProbe("CUSTOM+TMP", "open /tmp (write)", tmpPolicy, SANDBOX_PROBE_WRITE_TMP, false))
        return false;

    return true;
}

/**
 * Runs all sandcastles automated tests.
 * @return 0 on pass, non-zero on failure
 */
i32 main()
{
    if(!testPolicyPresets())
    {
        fprint(stderr, "sandcastles_test: testPolicyPresets failed");
        return 1;
    }

    if(!testArenaLifecycle())
    {
        fprint(stderr, "sandcastles_test: testArenaLifecycle failed");
        return 2;
    }

    if(!testSecureMemoryPool())
    {
        fprint(stderr, "sandcastles_test: testSecureMemoryPool failed");
        return 3;
    }

    if(!testOomStorm())
    {
        fprint(stderr, "sandcastles_test: testOomStorm failed");
        return 4;
    }

    if(!testGuardPageSmash())
    {
        fprint(stderr, "sandcastles_test: testGuardPageSmash failed");
        return 5;
    }

    if(!testQuarantineRecycle())
    {
        fprint(stderr, "sandcastles_test: testQuarantineRecycle failed");
        return 6;
    }

    if(!testSecureFile())
    {
        fprint(stderr, "sandcastles_test: testSecureFile failed");
        return 7;
    }

    if(!testIpcAndFdPassing())
    {
        fprint(stderr, "sandcastles_test: testIpcAndFdPassing failed");
        return 8;
    }

    if(!testCrashIsolation())
    {
        fprint(stderr, "sandcastles_test: testCrashIsolation failed");
        return 9;
    }

    if(!testOsBackends())
    {
        fprint(stderr, "sandcastles_test: testOsBackends failed");
        return 10;
    }

    if(!testPermissionMatrix())
    {
        fprint(stderr, "sandcastles_test: testPermissionMatrix failed");
        return 11;
    }

    print("sandcastles_test: PASS (policy, arena, secure_mem, oom_storm, guard_smash, quarantine, secure_file, ipc+fd, crash_iso, backends, live matrix)");
    return 0;
}
