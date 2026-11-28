#ifndef SANDCASTLES_LANDLOCK_H
#define SANDCASTLES_LANDLOCK_H

#include "vex.h"
#include "policy/policy.h"

/**
 * Probes whether Linux Landlock + seccomp-bpf backend is compiled on this target.
 * @return true on Linux targets
 */
bool Landlock_isSupported();

/**
 * Irreversibly locks the calling process on Linux using PR_SET_NO_NEW_PRIVS,
 * Landlock LSM path rules, and seccomp-bpf syscall filtering.
 * @param policy validated SandboxPolicy
 * @return true when kernel lockdown succeeded
 */
bool Landlock_lockSelf(const SandboxPolicy *policy);

#endif
