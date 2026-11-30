#ifndef SANDCASTLES_TEST_EDGE_MATRIX_VECTORS_H
#define SANDCASTLES_TEST_EDGE_MATRIX_VECTORS_H

#include "vex.h"

#define EDGE_SANDCASTLES_PAIRWISE_COUNT 41u

/**
 * Generated t=2 pairwise covering array for preset 'sandcastles'.
 * Full (2+e)^k space: 2500 | 2^k core: 32 | pairwise vectors: 41.
 *
 * u8 policyProfileMode - 0=off_zero_invalid, 1=on_web_content, 2=request_server, 3=image_decoder, 4=custom_tmp
 * u8 ipcPayloadMode    - 0=off_empty, 1=on_framed_msg, 2=oversize_msg, 3=zero_timeout, 4=closed_fd
 * u8 secureMemMode     - 0=off_alloc_free, 1=on_quarantine, 2=stale_handle_uaf, 3=double_free_handle, 4=oom_budget
 * u8 fileAccessMode    - 0=off_denied_etc, 1=on_brokered_fd, 2=path_traversal, 3=null_path, 4=write_denied
 * u8 isolationMode     - 0=off_in_proc, 1=on_probe_compute, 2=denied_socket, 3=denied_fs
 */
typedef struct SandcastlesEdgeVector {
    u8 policyProfileMode;
    u8 ipcPayloadMode;
    u8 secureMemMode;
    u8 fileAccessMode;
    u8 isolationMode;
} SandcastlesEdgeVector;

/**
 * Covering array of 41 t=2 pairwise vectors for preset 'sandcastles'.
 */
static const SandcastlesEdgeVector g_sandcastlesEdgePairwise[EDGE_SANDCASTLES_PAIRWISE_COUNT] = {
    { 3, 3, 0, 4, 0 },
    { 0, 2, 4, 0, 3 },
    { 0, 1, 2, 4, 2 },
    { 2, 2, 2, 1, 1 },
    { 1, 0, 3, 2, 3 },
    { 3, 0, 1, 3, 1 },
    { 4, 4, 4, 2, 0 },
    { 1, 4, 1, 1, 0 },
    { 2, 1, 0, 2, 1 },
    { 4, 4, 3, 4, 1 },
    { 4, 2, 0, 1, 2 },
    { 3, 2, 3, 0, 0 },
    { 1, 3, 1, 3, 2 },
    { 0, 3, 1, 1, 3 },
    { 3, 4, 2, 3, 2 },
    { 2, 0, 0, 3, 0 },
    { 4, 1, 0, 3, 3 },
    { 4, 3, 2, 0, 2 },
    { 2, 3, 1, 4, 3 },
    { 1, 1, 4, 3, 0 },
    { 0, 1, 3, 1, 0 },
    { 4, 0, 4, 0, 2 },
    { 2, 3, 3, 0, 1 },
    { 1, 0, 2, 2, 3 },
    { 0, 3, 4, 2, 1 },
    { 3, 2, 1, 2, 1 },
    { 2, 0, 4, 1, 0 },
    { 3, 1, 1, 1, 3 },
    { 0, 4, 0, 3, 0 },
    { 1, 2, 1, 4, 1 },
    { 3, 0, 2, 4, 3 },
    { 0, 0, 3, 3, 2 },
    { 2, 4, 0, 2, 2 },
    { 2, 4, 1, 0, 3 },
    { 1, 1, 4, 0, 3 },
    { 3, 0, 4, 3, 0 },
    { 4, 2, 2, 3, 0 },
    { 3, 0, 4, 4, 0 },
    { 3, 2, 0, 0, 3 },
    { 4, 0, 1, 0, 1 },
    { 1, 1, 0, 3, 3 }
};

#endif
