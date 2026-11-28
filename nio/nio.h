#ifndef SANDCASTLES_NIO_H
#define SANDCASTLES_NIO_H

#include "vex.h"
#include "re/nio/mem.h"

/**
 * Slot lifecycle states inside a SecureMemoryArena.
 */
typedef enum SecureSlotState {
    SECURE_SLOT_FREE = 0,
    SECURE_SLOT_LIVE = 1,
    SECURE_SLOT_QUARANTINE = 2,
} SecureSlotState;

;;CLASSNAME("SecureHandle")
/**
 * Generational handle referencing an allocation inside a SecureMemoryArena.
 * Stale handles fail resolution once the slot is freed or recycled.
 *
 * u32 slot - out-of-band metadata slot index
 * u32 gen  - generation counter (0 is invalid)
 */
typedef struct SecureHandle {
    u32 slot;
    u32 gen;
} SecureHandle;

;;CLASSNAME("SecureSlotMeta")
/**
 * Out-of-band allocation metadata kept outside the untrusted payload slab so
 * payload overflows cannot forge typeId, length, or generation state.
 *
 * u64 typeId   - caller-supplied type identifier
 * bytes length - requested payload byte count
 * bytes offset - 32-byte aligned offset inside the owning arena
 * u32 gen      - current slot generation
 * u32 state    - SecureSlotState enum value
 */
typedef struct SecureSlotMeta {
    u64 typeId;
    bytes length;
    bytes offset;
    u32 gen;
    u32 state;
} SecureSlotMeta;

;;CLASSNAME("SecureMemoryPool")
/**
 * Guarded virtual-memory pool owned by a single untrusted app or tab.
 * Brackets the payload region with inaccessible PROT_NONE guard pages.
 *
 * u8 *mapping          - base of full OS mapping including guard pages
 * bytes mappingBytes   - total mapped bytes including guard pages
 * u8 *payloadBase      - base of usable read/write payload region
 * bytes payloadBytes   - usable payload capacity in bytes
 * bytes pageSize       - OS VM page quantum
 * bytes maxPages       - hard page ceiling
 * bytes usedPages      - pages committed to SecureMemoryArena instances
 * u64 exhaustionCount  - refused arena or pool requests
 * bool live            - true while OS mapping is active
 */
typedef struct SecureMemoryPool {
    u8 *mapping;
    bytes mappingBytes;
    u8 *payloadBase;
    bytes payloadBytes;
    bytes pageSize;
    bytes maxPages;
    bytes usedPages;
    u64 exhaustionCount;
    bool live;
} SecureMemoryPool;

;;CLASSNAME("SecureMemoryArena")
/**
 * Per-tab or per-component bump/quarantine arena backed by SecureMemoryPool.
 * Stores all slot metadata out-of-band and zeroes freed slots in quarantine.
 *
 * SecureMemoryPool *pool - borrowed owning SecureMemoryPool
 * bytes arenaOffset      - byte offset into pool payloadBase
 * bytes arenaBytes       - hard byte capacity of this arena
 * bytes bumpCursor       - next unallocated byte offset
 * SecureSlotMeta *slots  - out-of-band slot table allocated outside the cage
 * u32 slotCapacity       - capacity of out-of-band slot table
 * u32 slotCount          - highest allocated slot count
 * u32 quarantine[16]     - FIFO quarantine ring of freed slot indices
 * u32 quarantineHead     - head index in quarantine ring
 * u32 quarantineCount    - number of slots currently quarantined
 * u64 exhaustionCount    - refused allocation count
 * bool live              - true while arena is active
 */
typedef struct SecureMemoryArena {
    SecureMemoryPool *pool;
    bytes arenaOffset;
    bytes arenaBytes;
    bytes bumpCursor;
    SecureSlotMeta *slots;
    u32 slotCapacity;
    u32 slotCount;
    u32 quarantine[16];
    u32 quarantineHead;
    u32 quarantineCount;
    u64 exhaustionCount;
    bool live;
} SecureMemoryArena;

/**
 * Returns the lazily initialized MemoryArena owned by sandcastles.
 * @return non-null MemoryArena pointer
 */
MemoryArena *Sandcastles_arena();

/**
 * Destroys the sandcastles MemoryArena and returns all pages to MemoryPool.
 */
fn Sandcastles_arenaShutdown();

/**
 * Returns a zeroed invalid SecureHandle.
 * @return invalid SecureHandle
 */
SecureHandle SecureHandle_zero();

/**
 * Returns whether a SecureHandle carries a non-zero generation.
 * @param self handle to inspect
 * @return true when non-zero generation
 */
bool SecureHandle_isValid(SecureHandle self);

/**
 * Allocates a guarded SecureMemoryPool with maxPages usable pages.
 * @param maxPages hard page ceiling (> 0)
 * @return owned SecureMemoryPool pointer, or nullptr on failure
 */
SecureMemoryPool *SecureMemoryPool_1(bytes maxPages);

/**
 * Allocates a guarded SecureMemoryPool with a default 64-page ceiling.
 * @return owned SecureMemoryPool pointer, or nullptr on failure
 */
SecureMemoryPool *SecureMemoryPool_0();

#define SecureMemoryPool(...) CONSTRUCTOR_DISPATCH(SecureMemoryPool, __VA_ARGS__)

/**
 * Unmaps the guarded OS region and destroys the SecureMemoryPool.
 * @param pool pool to destroy
 */
fn SecureMemoryPool_destroy(SecureMemoryPool *pool);

;;GETTER
bytes SecureMemoryPool_maxPages(const SecureMemoryPool *self);

;;GETTER
bytes SecureMemoryPool_usedPages(const SecureMemoryPool *self);

;;GETTER
u64 SecureMemoryPool_exhaustionCount(const SecureMemoryPool *self);

/**
 * Carves a SecureMemoryArena of maxPages from pool.
 * @param pool     owning SecureMemoryPool
 * @param maxPages page budget for this arena
 * @return owned SecureMemoryArena pointer, or nullptr if pool budget exceeded
 */
SecureMemoryArena *SecureMemoryArena_2(SecureMemoryPool *pool, bytes maxPages);

#define SecureMemoryArena(...) CONSTRUCTOR_DISPATCH(SecureMemoryArena, __VA_ARGS__)

/**
 * Destroys a SecureMemoryArena and zeroes its slot metadata.
 * @param arena arena to destroy
 */
fn SecureMemoryArena_destroy(SecureMemoryArena *arena);

/**
 * Allocates numBytes inside arena and returns a generational SecureHandle.
 * @param arena    target SecureMemoryArena
 * @param typeId   caller type identifier
 * @param numBytes requested payload size in bytes
 * @return valid SecureHandle, or SecureHandle_zero() on refusal
 */
SecureHandle SecureMemoryArena_alloc(SecureMemoryArena *arena, u64 typeId, bytes numBytes);

/**
 * Resolves a generational SecureHandle to its 32-byte aligned payload pointer.
 * Returns nullptr if the handle is stale, freed, quarantined, or out of range.
 * @param arena  owning SecureMemoryArena
 * @param handle generational handle to validate
 * @return payload pointer, or nullptr on invalid/stale handle
 */
any SecureMemoryArena_resolve(const SecureMemoryArena *arena, SecureHandle handle);

/**
 * Zeroes the payload, advances slot generation, and moves the slot into the
 * FIFO quarantine ring. Rejects double-free or stale handles.
 * @param arena  owning SecureMemoryArena
 * @param handle handle to release
 * @return true when freed, false on invalid or double-free
 */
bool SecureMemoryArena_free(SecureMemoryArena *arena, SecureHandle handle);

;;GETTER
u64 SecureMemoryArena_exhaustionCount(const SecureMemoryArena *self);

;;GETTER
u32 SecureMemoryArena_quarantineCount(const SecureMemoryArena *self);

#endif
