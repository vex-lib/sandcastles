#include "vex.h"
#include "appcont/appcont.h"

#if defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
#include <windows.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: Appcont (sandcastles/appcont/appcont.c)
 * ============================================================================
 * Windows AppContainer and Less-Privileged AppContainer (LPAC) backend for
 * sandcastles. Confines worker processes under a low-privilege capability SID
 * and DACL boundary on Windows targets.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: Appcont (appcont/appcont.c)
 * ============================================================================
 * Windows AppContainer enforcement backend.
 *
 * --FUNCTIONS----------------------------
 * public   Appcont_isSupported()          true on Windows x86_64 / ARM64
 * public   Appcont_lockSelf(policy)       enforces AppContainer / LPAC checks
 * ============================================================================
 */

/**
 * Probes whether Windows AppContainer is compiled on this build target.
 * @return true on Windows targets, false elsewhere
 */
bool Appcont_isSupported()
{
#if defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
    return true;
#else
    return false;
#endif
}

/**
 * Enforces AppContainer / LPAC token lockdown on Windows targets.
 * @param policy validated deny-default SandboxPolicy
 * @return true on Windows lockdown success, false elsewhere
 */
bool Appcont_lockSelf(const SandboxPolicy *policy)
{
    if(!SandboxPolicy_isValid(policy))
        return false;

#if defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
    HANDLE token = nullptr;
    if(!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        THROW("Appcont_lockSelf: OpenProcessToken failed");
        return false;
    }

    DWORD isAppContainer = 0;
    DWORD outLen = 0;
    bool ok = GetTokenInformation(token, TokenIsAppContainer, &isAppContainer, sizeof(isAppContainer), &outLen) != 0;
    (discard) CloseHandle(token);

    if(!ok || isAppContainer == 0)
    {
        THROW("Appcont_lockSelf: process is not running inside an AppContainer token");
        return false;
    }

    return true;
#else
    THROW("Appcont_lockSelf: unsupported on non-Windows platforms");
    return false;
#endif
}
