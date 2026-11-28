#ifndef SANDCASTLES_SEATBELT_H
#define SANDCASTLES_SEATBELT_H

#include "vex.h"
#include "policy/policy.h"

/**
 * Probes whether macOS Seatbelt enforcement is compiled on this target.
 * @return true on Apple platforms
 */
bool Seatbelt_isSupported();

/**
 * Irreversibly locks the calling process using a deny-default macOS Seatbelt
 * SBPL profile derived from policy.
 * @param policy validated SandboxPolicy
 * @return true when sandbox_init succeeded
 */
bool Seatbelt_lockSelf(const SandboxPolicy *policy);

#endif
