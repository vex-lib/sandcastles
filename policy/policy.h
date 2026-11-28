#ifndef SANDCASTLES_POLICY_H
#define SANDCASTLES_POLICY_H

#include "vex.h"

/**
 * Built-in role profiles matching Ladybird multi-process isolation.
 */
typedef enum SandboxProfile {
    SANDBOX_PROFILE_WEB_CONTENT = 0,
    SANDBOX_PROFILE_IMAGE_DECODER = 1,
    SANDBOX_PROFILE_REQUEST_SERVER = 2,
    SANDBOX_PROFILE_CUSTOM = 3,
} SandboxProfile;

/**
 * Capability flags granted on top of deny-default lockdown.
 */
typedef enum SandboxCapability {
    SANDBOX_CAP_NONE = 0,
    SANDBOX_CAP_NET_OUTBOUND = 1 << 0,
    SANDBOX_CAP_FS_READ_TMP = 1 << 1,
    SANDBOX_CAP_IPC_ONLY = 1 << 2,
} SandboxCapability;

;;CLASSNAME("SandboxPolicy")
/**
 * Deny-default OS sandbox policy descriptor for an isolated worker process.
 *
 * u32 profile       - SandboxProfile role preset
 * u32 capabilities  - bitmask of SandboxCapability grants
 * bytes maxPages    - optional arena page ceiling (0 means default)
 * u32 timeoutMs     - bounded watchdog wait in milliseconds
 * bool denyDefault  - fail-closed baseline; must remain true
 */
typedef struct SandboxPolicy {
    u32 profile;
    u32 capabilities;
    bytes maxPages;
    u32 timeoutMs;
    bool denyDefault;
} SandboxPolicy;

/**
 * Constructs a default WEB_CONTENT SandboxPolicy.
 * @return initialized deny-default SandboxPolicy
 */
SandboxPolicy SandboxPolicy_0();

/**
 * Constructs a SandboxPolicy for the requested SandboxProfile preset.
 * @param profile SandboxProfile value
 * @return initialized deny-default SandboxPolicy
 */
SandboxPolicy SandboxPolicy_1(u32 profile);

#define SandboxPolicy(...) CONSTRUCTOR_DISPATCH(SandboxPolicy, __VA_ARGS__)

/**
 * Returns a zeroed SandboxPolicy value.
 * @return zeroed SandboxPolicy
 */
SandboxPolicy SandboxPolicy_zero();

;;GETTER
u32 SandboxPolicy_profile(const SandboxPolicy *self);

;;GETTER
u32 SandboxPolicy_capabilities(const SandboxPolicy *self);

;;GETTER
bytes SandboxPolicy_maxPages(const SandboxPolicy *self);

;;GETTER
u32 SandboxPolicy_timeoutMs(const SandboxPolicy *self);

;;GETTER
bool SandboxPolicy_denyDefault(const SandboxPolicy *self);

;;SETTER
bool SandboxPolicy_setCapabilities(SandboxPolicy *self, u32 capabilities);

;;SETTER
bool SandboxPolicy_setMaxPages(SandboxPolicy *self, bytes maxPages);

;;SETTER
bool SandboxPolicy_setTimeoutMs(SandboxPolicy *self, u32 timeoutMs);

/**
 * Validates that a policy is deny-default with a bounded non-zero timeout.
 * @param self policy to inspect
 * @return true when policy satisfies security invariants
 */
bool SandboxPolicy_isValid(const SandboxPolicy *self);

#endif
