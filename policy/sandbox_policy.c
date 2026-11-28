#include "vex.h"
#include "policy/policy.h"

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SandboxPolicy (sandcastles/policy/sandbox_policy.c)
 * ============================================================================
 * Value-type capability policy owned by sandcastles. Encodes deny-default
 * restrictions, role presets (WebContent, ImageDecoder, RequestServer),
 * arena page ceilings, and bounded watchdog timeouts.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SandboxPolicy (policy/sandbox_policy.c)
 * ============================================================================
 * Immutable-by-default capability policy passed to SandboxProcess before
 * locking down a worker process.
 *
 * --CONSTANTS----------------------------
 * private  const u32 DEFAULT_TIMEOUT_MS   5000 ms bounded wait ceiling
 * private  const bytes IMAGE_MAX_PAGES    256 pages for untrusted decoding
 *
 * --FIELDS-------------------------------
 * public   u32   profile                  SandboxProfile preset
 * public   u32   capabilities             SandboxCapability bitmask
 * public   bytes maxPages                 arena page budget (0 = unbounded)
 * public   u32   timeoutMs                bounded wait in milliseconds
 * public   bool  denyDefault              fail-closed baseline (true)
 *
 * --CONSTRUCTORS-------------------------
 * public   SandboxPolicy_0()              WEB_CONTENT deny-default preset
 * public   SandboxPolicy_1(profile)       preset for requested SandboxProfile
 * public   SandboxPolicy_zero()           zeroed value type
 *
 * --FUNCTIONS----------------------------
 * public   SandboxPolicy_isValid(self)    verifies deny-default and timeout
 *
 * --GETTERS------------------------------
 * public   SandboxPolicy_profile(self)
 * public   SandboxPolicy_capabilities(self)
 * public   SandboxPolicy_maxPages(self)
 * public   SandboxPolicy_timeoutMs(self)
 * public   SandboxPolicy_denyDefault(self)
 *
 * --SETTERS------------------------------
 * public   SandboxPolicy_setCapabilities(self, capabilities)
 * public   SandboxPolicy_setMaxPages(self, maxPages)
 * public   SandboxPolicy_setTimeoutMs(self, timeoutMs)
 * ============================================================================
 */

static constexpr u32 DEFAULT_TIMEOUT_MS = 5000u;
static constexpr bytes IMAGE_MAX_PAGES = 256u;

;;SETTER
static fn SandboxPolicy_setProfile(SandboxPolicy *self, u32 profile)
{
    if(!self)
        return;

    (*self).profile = profile;
}

;;SETTER
static fn SandboxPolicy_setDenyDefault(SandboxPolicy *self, bool denyDefault)
{
    if(!self)
        return;

    (*self).denyDefault = denyDefault;
}

;;CONSTRUCTOR
/**
 * Returns a zeroed SandboxPolicy value.
 * @return zeroed SandboxPolicy
 */
SandboxPolicy SandboxPolicy_zero()
{
    SandboxPolicy policy;
    memset(&policy, 0, sizeof(policy));

    return policy;
}

;;CONSTRUCTOR
/**
 * Constructs a SandboxPolicy for the given SandboxProfile preset.
 * @param profile SandboxProfile value
 * @return initialized SandboxPolicy
 */
SandboxPolicy SandboxPolicy_1(u32 profile)
{
    SandboxPolicy policy = SandboxPolicy_zero();
    SandboxPolicy_setProfile(&policy, profile);
    SandboxPolicy_setDenyDefault(&policy, true);
    SandboxPolicy_setTimeoutMs(&policy, DEFAULT_TIMEOUT_MS);

    if(profile == SANDBOX_PROFILE_WEB_CONTENT)
    {
        SandboxPolicy_setCapabilities(&policy, SANDBOX_CAP_IPC_ONLY);
        SandboxPolicy_setMaxPages(&policy, 0);
    }
    else if(profile == SANDBOX_PROFILE_IMAGE_DECODER)
    {
        SandboxPolicy_setCapabilities(&policy, SANDBOX_CAP_IPC_ONLY);
        SandboxPolicy_setMaxPages(&policy, IMAGE_MAX_PAGES);
    }
    else if(profile == SANDBOX_PROFILE_REQUEST_SERVER)
    {
        SandboxPolicy_setCapabilities(&policy, SANDBOX_CAP_IPC_ONLY | SANDBOX_CAP_NET_OUTBOUND);
        SandboxPolicy_setMaxPages(&policy, 0);
    }
    else
    {
        SandboxPolicy_setCapabilities(&policy, SANDBOX_CAP_NONE);
        SandboxPolicy_setMaxPages(&policy, 0);
    }

    return policy;
}

;;CONSTRUCTOR
/**
 * Constructs a default WEB_CONTENT SandboxPolicy.
 * @return initialized SandboxPolicy
 */
SandboxPolicy SandboxPolicy_0()
{
    return SandboxPolicy_1(SANDBOX_PROFILE_WEB_CONTENT);
}

;;GETTER
/**
 * Reads the policy profile preset.
 * @param self policy pointer
 * @return profile enum value, or 0 on null
 */
u32 SandboxPolicy_profile(const SandboxPolicy *self)
{
    if(!self)
        return 0;

    return (*self).profile;
}

;;GETTER
/**
 * Reads the granted capability bitmask.
 * @param self policy pointer
 * @return capability bitmask, or 0 on null
 */
u32 SandboxPolicy_capabilities(const SandboxPolicy *self)
{
    if(!self)
        return 0;

    return (*self).capabilities;
}

;;GETTER
/**
 * Reads the arena page ceiling.
 * @param self policy pointer
 * @return maxPages, or 0 on null
 */
bytes SandboxPolicy_maxPages(const SandboxPolicy *self)
{
    if(!self)
        return 0;

    return (*self).maxPages;
}

;;GETTER
/**
 * Reads the bounded wait timeout in milliseconds.
 * @param self policy pointer
 * @return timeoutMs, or 0 on null
 */
u32 SandboxPolicy_timeoutMs(const SandboxPolicy *self)
{
    if(!self)
        return 0;

    return (*self).timeoutMs;
}

;;GETTER
/**
 * Reads whether the policy enforces deny-default lockdown.
 * @param self policy pointer
 * @return true when deny-default is enabled
 */
bool SandboxPolicy_denyDefault(const SandboxPolicy *self)
{
    if(!self)
        return false;

    return (*self).denyDefault;
}

;;SETTER
/**
 * Updates the granted capability bitmask.
 * @param self         policy pointer
 * @param capabilities new capability flags
 * @return true on success
 */
bool SandboxPolicy_setCapabilities(SandboxPolicy *self, u32 capabilities)
{
    if(!self)
        return false;

    (*self).capabilities = capabilities;

    return true;
}

;;SETTER
/**
 * Updates the arena page budget.
 * @param self     policy pointer
 * @param maxPages new page budget (0 means unbounded)
 * @return true on success
 */
bool SandboxPolicy_setMaxPages(SandboxPolicy *self, bytes maxPages)
{
    if(!self)
        return false;

    (*self).maxPages = maxPages;

    return true;
}

;;SETTER
/**
 * Updates the bounded wait timeout in milliseconds.
 * @param self      policy pointer
 * @param timeoutMs non-zero timeout in milliseconds
 * @return true when timeoutMs is valid
 */
bool SandboxPolicy_setTimeoutMs(SandboxPolicy *self, u32 timeoutMs)
{
    if(!self)
        return false;

    if(timeoutMs == 0)
        return false;

    (*self).timeoutMs = timeoutMs;

    return true;
}

/**
 * Checks that the policy enforces deny-default and a bounded timeout.
 * @param self policy pointer
 * @return true when valid
 */
bool SandboxPolicy_isValid(const SandboxPolicy *self)
{
    if(!self)
        return false;

    if(!SandboxPolicy_denyDefault(self))
        return false;

    if(SandboxPolicy_timeoutMs(self) == 0)
        return false;

    return true;
}
