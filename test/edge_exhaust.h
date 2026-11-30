#ifndef VEX_SANDCASTLES_EDGE_EXHAUST_H
#define VEX_SANDCASTLES_EDGE_EXHAUST_H

#include "vex.h"

/**
 * Runs the 4-tier (2 + e)^k exhaustion, poison, chaos, and CVE memory-fault
 * suite for vex/sandcastles using the supplied deterministic chaos seed.
 * @param seed deterministic PRNG seed for Tier 3 chaos
 * @return 0 on full pass, non-zero failure count otherwise
 */
i32 SandcastlesEdgeExhaust_runAll(u64 seed);

#endif
