#include "vex.h"
#include "re/nio/mem.h"
#include "re/primitive/vex-string.h"
#include "sandcastles.h"
#include "edge_exhaust.h"
#include "edge_matrix_vectors.h"

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SandcastlesEdgeExhaust (sandcastles/test/edge_exhaust.c)
 * ============================================================================
 * Four-tier (2 + e)^k combinatorial exhaustion, poison-value sweep, seeded
 * chaos, and CVE memory-fault death test harness for vex/sandcastles.
 * Exercises SandboxPolicy profiles, SecureMemoryPool/SecureMemoryArena handles,
 * SecureFile fail-closed policy gating, IpcChannel framing, and CVE probes.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SandcastlesEdgeExhaust (test/edge_exhaust.c)
 * ============================================================================
 * Headless 4-tier combinatorial and CVE harness for vex/sandcastles.
 *
 * --FUNCTIONS----------------------------
 * private  xorshift64(state)                   deterministic PRNG step
 * private  runVector(vec)                      executes one (2+e)^5 state vector
 * private  tier1Combinatorial()                2^5 power set + t=2 pairwise array
 * private  tier2PoisonSweep()                  null, OOB, traversal, poison probes
 * private  tier3ChaosLoop(seed)                seeded random vector mutations
 * private  tier4CveMemoryProbes()              fork() SIGABRT + UAF + fault probes
 * public   SandcastlesEdgeExhaust_runAll(seed) runs all 4 tiers
 * ============================================================================
 */

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static i32 g_edgeFailures = 0;

/**
 * Records a failed edge-matrix assertion to stderr.
 * @param expr failed condition expression
 * @param line source line number
 */
static fn edgeFail(string expr, i32 line)
{
    fprint(stderr, "sandcastles edge_exhaust FAIL line ", line, ": ", expr);
    g_edgeFailures++;
}

#define EDGE_CHECK(cond)               \
    do                                 \
    {                                  \
        if (!(cond))                   \
        {                              \
            edgeFail(#cond, __LINE__); \
        }                              \
    } while (0)

/**
 * Advances a deterministic xorshift64* PRNG state.
 * @param state non-zero PRNG state pointer
 * @return next 64-bit pseudo-random value
 */
static u64 xorshift64(u64 *state)
{
    u64 x = *state;
    if (x == 0u)
    {
        x = 0x9E3779B97F4A7C15ULL;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/**
 * Executes one (2 + e)^5 sandcastles state vector across policy, secure mem, file, and IPC.
 * @param vec state-index tuple across the 5 sandcastles axes
 */
static fn runVector(SandcastlesEdgeVector vec)
{
    SandboxProfile profiles[5] = {
        SANDBOX_PROFILE_WEB_CONTENT,
        SANDBOX_PROFILE_REQUEST_SERVER,
        SANDBOX_PROFILE_IMAGE_DECODER,
        SANDBOX_PROFILE_CUSTOM,
        SANDBOX_PROFILE_WEB_CONTENT
    };
    SandboxPolicy policy = SandboxPolicy(profiles[vec.policyProfileMode % 5u]);
    if (vec.policyProfileMode == 4u)
    {
        policy = SandboxPolicy_zero();
        EDGE_CHECK(!SandboxPolicy_isValid(&policy));
    }
    else
    {
        EDGE_CHECK(SandboxPolicy_isValid(&policy));
    }

    SecureMemoryPool *pool = SecureMemoryPool(4u);
    EDGE_CHECK(pool != nullptr);
    if (pool != nullptr)
    {
        SecureMemoryArena *arena = SecureMemoryArena(pool, 2u);
        EDGE_CHECK(arena != nullptr);
        if (arena != nullptr)
        {
            bytes sizes[5] = { 32u, 64u, 256u, 1024u, 65536u };
            bytes req = sizes[vec.secureMemMode % 5u];
            SecureHandle h = SecureMemoryArena_alloc(arena, 1u + (u64) vec.isolationMode, req);
            if (req <= 16384u)
            {
                EDGE_CHECK(SecureHandle_isValid(h));
                any ptr = SecureMemoryArena_resolve(arena, h);
                EDGE_CHECK(ptr != nullptr);
                EDGE_CHECK(SecureMemoryArena_free(arena, h));
                EDGE_CHECK(SecureMemoryArena_resolve(arena, h) == nullptr);
                EDGE_CHECK(!SecureMemoryArena_free(arena, h));
            }
            else
            {
                EDGE_CHECK(!SecureHandle_isValid(h));
            }
            SecureMemoryArena_destroy(arena);
        }
        SecureMemoryPool_destroy(pool);
    }

    string paths[4] = { "/etc/passwd", "/tmp/../etc/passwd", "", "/nonexistent/sandcastles" };
    string path = paths[vec.fileAccessMode % 4u];
    SecureFile sf = SecureFile_open(&policy, path, (vec.fileAccessMode % 2u) == 0u ? SECURE_FILE_READ : SECURE_FILE_WRITE);
    EDGE_CHECK(!SecureFile_isOpen(&sf));

    IpcChannel a = IpcChannel_zero();
    IpcChannel b = IpcChannel_zero();
    if (IpcChannel_pair(&a, &b))
    {
        u8 payload[16];
        memset(payload, (i32) (0x40u + vec.ipcPayloadMode), sizeof(payload));
        u32 lengths[5] = { 0u, 1u, 4u, 16u, 8u };
        u32 sendLen = lengths[vec.ipcPayloadMode % 5u];
        bool sent = IpcChannel_send(&a, 10u + (u32) vec.ipcPayloadMode, payload, sendLen, 200u);
        if (sent)
        {
            u8 recvBuf[32];
            u32 tag = 0u;
            u32 gotLen = 0u;
            bool recvd = IpcChannel_recv(&b, &tag, recvBuf, sizeof(recvBuf), &gotLen, 200u);
            EDGE_CHECK(recvd);
            EDGE_CHECK(gotLen == sendLen);
        }
        IpcChannel_close(&a);
        IpcChannel_close(&b);
    }
}

/**
 * Tier 1: executes the exact 2^5 binary power set and Python-emitted t=2 pairwise array.
 */
static fn tier1Combinatorial()
{
    for (u32 mask = 0u; mask < 32u; mask++)
    {
        SandcastlesEdgeVector v = {
            (u8) ((mask >> 0u) & 1u),
            (u8) ((mask >> 1u) & 1u),
            (u8) ((mask >> 2u) & 1u),
            (u8) ((mask >> 3u) & 1u),
            (u8) ((mask >> 4u) & 1u)
        };
        runVector(v);
    }

    for (bytes i = 0u; i < EDGE_SANDCASTLES_PAIRWISE_COUNT; i++)
    {
        runVector(g_sandcastlesEdgePairwise[i]);
    }
}

/**
 * Tier 2: sweeps poison values (nullptr, zero policy, oversized alloc, traversal, invalid handle).
 */
static fn tier2PoisonSweep()
{
    EDGE_CHECK(!SandboxPolicy_isValid(nullptr));
    SandboxPolicy zero = SandboxPolicy_zero();
    EDGE_CHECK(!SandboxPolicy_isValid(&zero));

    EDGE_CHECK(SecureMemoryPool(0u) == nullptr);
    EDGE_CHECK(SecureMemoryArena(nullptr, 1u) == nullptr);
    SecureHandle bad = { 0u };
    EDGE_CHECK(!SecureHandle_isValid(bad));
    EDGE_CHECK(SecureMemoryArena_resolve(nullptr, bad) == nullptr);
    EDGE_CHECK(!SecureMemoryArena_free(nullptr, bad));

    SecureFile nullFile = SecureFile_open(nullptr, "/etc/passwd", SECURE_FILE_READ);
    EDGE_CHECK(!SecureFile_isOpen(&nullFile));
    SecureFile nullPath = SecureFile_open(&zero, nullptr, SECURE_FILE_READ);
    EDGE_CHECK(!SecureFile_isOpen(&nullPath));

    IpcChannel ch = IpcChannel_zero();
    EDGE_CHECK(!IpcChannel_send(&ch, 1u, nullptr, 4u, 50u));
    u32 tag = 0u;
    u32 len = 0u;
    EDGE_CHECK(!IpcChannel_recv(&ch, &tag, nullptr, 0u, &len, 50u));
    IpcChannel_close(&ch);
}

/**
 * Tier 3: runs deterministic xorshift64* chaos over the 5 sandcastles axes.
 * @param seed initial PRNG seed
 */
static fn tier3ChaosLoop(u64 seed)
{
    u64 rng = seed;
    for (u32 i = 0u; i < 64u; i++)
    {
        u64 r = xorshift64(&rng);
        SandcastlesEdgeVector v = {
            (u8) (r % 5u),
            (u8) ((r >> 8u) % 5u),
            (u8) ((r >> 16u) % 5u),
            (u8) ((r >> 24u) % 5u),
            (u8) ((r >> 32u) % 4u)
        };
        runVector(v);
    }
}

/**
 * Helper running a forked death test expecting SIGABRT with FATAL MEMORY FAULT + tip:.
 * @param mode 0 for double-free, 1 for FREED sentinel
 */
static fn runDeathProbe(i32 mode)
{
    i32 pipeFds[2];
    if (pipe(pipeFds) != 0)
    {
        edgeFail("pipe failed", __LINE__);
        return;
    }

    pid_t pid = fork();
    if (pid == 0)
    {
        (discard) close(pipeFds[0]);
        (discard) dup2(pipeFds[1], STDERR_FILENO);
        (discard) close(pipeFds[1]);

        MemoryArena *arena = Sandcastles_arena();
        any blk = MemoryArena_alloc(arena, 5096u, 64u);
        if (blk == nullptr)
        {
            _exit(2);
        }
        MemoryArena_free(arena, blk);
        if (mode == 0)
        {
            MemoryArena_free(arena, blk);
        }
        else
        {
            MemoryHeader *hdr = ((MemoryHeader*) blk) - 1;
            MemoryArena_free(arena, hdr);
        }
        _exit(3);
    }

    (discard) close(pipeFds[1]);
    utf8 buf[2048];
    bytes total = 0u;
    for (;;)
    {
        i64 n = read(pipeFds[0], buf + total, sizeof(buf) - 1u - total);
        if (n <= 0)
        {
            break;
        }
        total += (bytes) n;
        if (total >= sizeof(buf) - 1u)
        {
            break;
        }
    }
    buf[total] = '\0';
    (discard) close(pipeFds[0]);

    i32 status = 0;
    (discard) waitpid(pid, &status, 0);
    EDGE_CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT);
    EDGE_CHECK(string_contains(buf, "FATAL MEMORY FAULT"));
    EDGE_CHECK(string_contains(buf, "tip:"));
}

/**
 * Tier 4: CVE memory-fault probes on Sandcastles_arena().
 */
static fn tier4CveMemoryProbes()
{
    MemoryArena *arena = Sandcastles_arena();
    EDGE_CHECK(arena != nullptr);

    any blk = MemoryArena_alloc(arena, 5097u, 128u);
    EDGE_CHECK(blk != nullptr);
    EDGE_CHECK(!Memory_isFreed(blk));
    EDGE_CHECK(Memory_safeHeader(blk) != nullptr);

    MemoryArena_free(arena, blk);
    EDGE_CHECK(Memory_isFreed(blk));
    EDGE_CHECK(Memory_safeHeader(blk) == nullptr);
    EDGE_CHECK(Memory_type(blk) == 0u);
    EDGE_CHECK(Memory_length(blk) == 0u);
    EDGE_CHECK(Memory_realloc(blk, 256u) == nullptr);

    Memory_setFaultPolicy(MEMORY_FAULT_RETURN_FALSE);
    EDGE_CHECK(!MemoryArena_free(arena, blk));
    Memory_setFaultPolicy(MEMORY_FAULT_ABORT);

    runDeathProbe(0);
    runDeathProbe(1);
}

/**
 * Runs all 4 tiers of the vex/sandcastles edge-matrix exhaustion suite.
 * @param seed deterministic PRNG seed for Tier 3 chaos
 * @return 0 on pass, non-zero failure count otherwise
 */
i32 SandcastlesEdgeExhaust_runAll(u64 seed)
{
    g_edgeFailures = 0;
    tier1Combinatorial();
    tier2PoisonSweep();
    tier3ChaosLoop(seed);
    tier4CveMemoryProbes();
    return g_edgeFailures;
}

#if defined(EDGE_EXHAUST_STANDALONE)
/**
 * Standalone entry point supporting --edge-seed <u64>.
 * @param argc argument count
 * @param argv argument vector
 * @return 0 on pass, non-zero on failure
 */
i32 main(i32 argc, utf8 **argv)
{
    u64 seed = 20261126ULL;
    for (i32 i = 1; i + 1 < argc; i++)
    {
        if (string_equals(argv[i], "--edge-seed"))
        {
            seed = (u64) strtoull(argv[i + 1], nullptr, 10);
        }
    }
    i32 failures = SandcastlesEdgeExhaust_runAll(seed);
    if (failures != 0)
    {
        fprint(stderr, "sandcastles edge_exhaust: ", failures, " FAILURES");
        return 1;
    }
    print("sandcastles edge_exhaust: PASS (seed=", seed, ")");
    return 0;
}
#endif
