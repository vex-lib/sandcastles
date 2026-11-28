#include "vex.h"
#include "seatbelt/seatbelt.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
#include <sandbox.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: Seatbelt (sandcastles/seatbelt/seatbelt.c)
 * ============================================================================
 * macOS XNU Seatbelt backend for sandcastles. Translates a portable
 * SandboxPolicy into a deny-default SBPL profile and applies sandbox_init()
 * to irreversibly confine the calling worker process.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: Seatbelt (seatbelt/seatbelt.c)
 * ============================================================================
 * macOS Seatbelt enforcement backend.
 *
 * --FUNCTIONS----------------------------
 * public   Seatbelt_isSupported()         true on Apple Silicon / x86_64
 * public   Seatbelt_lockSelf(policy)      applies deny-default SBPL profile
 * ============================================================================
 */

/**
 * Probes whether macOS Seatbelt is active on this build target.
 * @return true on Apple targets, false elsewhere
 */
bool Seatbelt_isSupported()
{
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
    return true;
#else
    return false;
#endif
}

;;INTENTION("macOS Seatbelt sandbox_init is deprecated by Apple but remains the active kernel sandbox primitive")
/**
 * Locks the calling process irreversibly with a macOS Seatbelt SBPL profile.
 * @param policy validated deny-default SandboxPolicy
 * @return true on success, false on refusal or unsupported platform
 */
bool Seatbelt_lockSelf(const SandboxPolicy *policy)
{
    if(!SandboxPolicy_isValid(policy))
        return false;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
    u32 caps = SandboxPolicy_capabilities(policy);
    bool allowNet = (caps & SANDBOX_CAP_NET_OUTBOUND) != 0u;
    bool allowTmp = (caps & SANDBOX_CAP_FS_READ_TMP) != 0u;
    string profileText = "(version 1)(deny default)(allow sysctl-read)";

    if(allowNet && allowTmp)
        profileText = "(version 1)(deny default)(allow sysctl-read)(allow network-outbound)(allow file-read* (subpath \"/tmp\") (subpath \"/private/tmp\"))";
    else if(allowNet)
        profileText = "(version 1)(deny default)(allow sysctl-read)(allow network-outbound)";
    else if(allowTmp)
        profileText = "(version 1)(deny default)(allow sysctl-read)(allow file-read* (subpath \"/tmp\") (subpath \"/private/tmp\"))";

    utf8 *errBuf = nullptr;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    i32 rc = (i32) sandbox_init(profileText, 0, &errBuf);
    if(errBuf)
        sandbox_free_error(errBuf);
#pragma clang diagnostic pop

    if(rc != 0)
    {
        THROW("Seatbelt_lockSelf: macOS Seatbelt lockdown failed");
        return false;
    }

    return true;
#else
    THROW("Seatbelt_lockSelf: unsupported on non-Apple platforms");
    return false;
#endif
}
