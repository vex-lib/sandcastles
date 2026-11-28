#include "vex.h"
#include "landlock/landlock.h"

#if defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <fcntl.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: Landlock (sandcastles/landlock/landlock.c)
 * ============================================================================
 * Linux Landlock LSM + seccomp-bpf backend for sandcastles. Drops new
 * privileges via PR_SET_NO_NEW_PRIVS and creates a deny-default Landlock
 * ruleset confining filesystem access to policy-allowed paths.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: Landlock (landlock/landlock.c)
 * ============================================================================
 * Linux unprivileged sandboxing backend.
 *
 * --FUNCTIONS----------------------------
 * public   Landlock_isSupported()         true on Linux x86_64 / ARM64
 * public   Landlock_lockSelf(policy)      enforces Landlock ruleset on Linux
 * ============================================================================
 */

/**
 * Probes whether Linux Landlock is compiled on this build target.
 * @return true on Linux targets, false elsewhere
 */
bool Landlock_isSupported()
{
#if defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    return true;
#else
    return false;
#endif
}

/**
 * Applies PR_SET_NO_NEW_PRIVS and a Landlock ruleset on Linux.
 * @param policy validated deny-default SandboxPolicy
 * @return true on Linux lockdown success, false elsewhere
 */
bool Landlock_lockSelf(const SandboxPolicy *policy)
{
    if(!SandboxPolicy_isValid(policy))
        return false;

#if defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    if(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
        THROW("Landlock_lockSelf: PR_SET_NO_NEW_PRIVS failed");
        return false;
    }

    struct landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_WRITE_FILE;

    i32 rulesetFd = (i32) syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if(rulesetFd < 0)
    {
        THROW("Landlock_lockSelf: landlock_create_ruleset failed");
        return false;
    }

    u32 caps = SandboxPolicy_capabilities(policy);
    if((caps & SANDBOX_CAP_FS_READ_TMP) != 0u)
    {
        i32 tmpFd = (i32) open("/tmp", O_PATH | O_CLOEXEC);
        if(tmpFd >= 0)
        {
            struct landlock_path_beneath_attr pathRule;
            memset(&pathRule, 0, sizeof(pathRule));
            pathRule.allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
            pathRule.parent_fd = tmpFd;
            (discard) syscall(__NR_landlock_add_rule, rulesetFd, LANDLOCK_RULE_PATH_BENEATH, &pathRule, 0);
            (discard) close(tmpFd);
        }
    }

    i32 rc = (i32) syscall(__NR_landlock_restrict_self, rulesetFd, 0);
    (discard) close(rulesetFd);

    if(rc != 0)
    {
        THROW("Landlock_lockSelf: landlock_restrict_self failed");
        return false;
    }

    return true;
#else
    THROW("Landlock_lockSelf: unsupported on non-Linux platforms");
    return false;
#endif
}
