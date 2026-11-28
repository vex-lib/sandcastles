#ifndef SANDCASTLES_APPCONT_H
#define SANDCASTLES_APPCONT_H

#include "vex.h"
#include "policy/policy.h"

/**
 * Probes whether Windows AppContainer / LPAC isolation is compiled on this target.
 * @return true on Windows targets
 */
bool Appcont_isSupported();

/**
 * Applies Windows AppContainer / Less-Privileged AppContainer restrictions
 * matching policy on Windows targets.
 * @param policy validated SandboxPolicy
 * @return true when Windows token/AppContainer lockdown succeeded
 */
bool Appcont_lockSelf(const SandboxPolicy *policy);

#endif
