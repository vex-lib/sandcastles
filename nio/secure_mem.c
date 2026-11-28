#include "vex.h"
#include "nio/nio.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <sys/mman.h>
#elif defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
#include <windows.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SecureMemory (sandcastles/nio/secure_mem.c)
 * ============================================================================
 * Isolated three-tier memory cage (SecureMemoryPool owns SecureMemoryArena
 * owns SecureHandle) for untrusted apps and browser tabs. Uses PROT_NONE
 * guard pages around the OS payload mapping, a separate guarded out-of-band
 * metadata mapping, zero-on-free FIFO quarantine, and generational handles.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SecureMemoryPool / SecureMemoryArena (nio/secure_mem.c)
 * ============================================================================
 * Guarded virtual memory pool and per-tab arena with out-of-band metadata.
 *
 * --CONSTANTS----------------------------
 * private  const bytes DEFAULT_POOL_PAGES     64-page default pool budget
 * private  const u32   DEFAULT_SLOT_CAP       256 out-of-band metadata slots
 * private  const u32   QUARANTINE_CAP         16-slot FIFO quarantine ring
 *
 * --CONSTRUCTORS-------------------------
 * public   SecureHandle_zero()                invalid zeroed handle
 * public   SecureMemoryPool_0()               guarded pool (64 pages)
 * public   SecureMemoryPool_1(maxPages)       guarded pool with hard ceiling
 * public   SecureMemoryArena_2(pool, pages)   carved per-tab arena
 *
 * --FUNCTIONS----------------------------
 * public   SecureHandle_isValid(self)         checks non-zero generation
 * public   SecureMemoryPool_destroy(pool)     unmaps guarded OS region
 * public   SecureMemoryArena_destroy(arena)   clears out-of-band metadata
 * public   SecureMemoryArena_alloc(...)       32B-aligned guarded allocation
 * public   SecureMemoryArena_resolve(...)     generational handle validation
 * public   SecureMemoryArena_free(...)        zero-on-free + FIFO quarantine
 * ============================================================================
 */

static constexpr bytes DEFAULT_POOL_PAGES = 64;
static constexpr u32 DEFAULT_SLOT_CAP = 256u;
static constexpr u32 QUARANTINE_CAP = 16u;

;;GETTER
static u32 SecureHandle_slot(SecureHandle h)
{
    return h.slot;
}

;;GETTER
static u32 SecureHandle_gen(SecureHandle h)
{
    return h.gen;
}

;;SETTER
static fn SecureHandle_setSlot(SecureHandle *h, u32 slot)
{
    if(!h)
        return;

    (*h).slot = slot;
}

;;SETTER
static fn SecureHandle_setGen(SecureHandle *h, u32 gen)
{
    if(!h)
        return;

    (*h).gen = gen;
}

;;SETTER
static fn SecureSlotMeta_setTypeId(SecureSlotMeta *m, u64 typeId)
{
    (*m).typeId = typeId;
}

;;GETTER
static bytes SecureSlotMeta_length(const SecureSlotMeta *m)
{
    return (*m).length;
}

;;SETTER
static fn SecureSlotMeta_setLength(SecureSlotMeta *m, bytes length)
{
    (*m).length = length;
}

;;GETTER
static bytes SecureSlotMeta_offset(const SecureSlotMeta *m)
{
    return (*m).offset;
}

;;SETTER
static fn SecureSlotMeta_setOffset(SecureSlotMeta *m, bytes offset)
{
    (*m).offset = offset;
}

;;GETTER
static u32 SecureSlotMeta_gen(const SecureSlotMeta *m)
{
    return (*m).gen;
}

;;SETTER
static fn SecureSlotMeta_setGen(SecureSlotMeta *m, u32 gen)
{
    (*m).gen = gen;
}

;;GETTER
static u32 SecureSlotMeta_state(const SecureSlotMeta *m)
{
    return (*m).state;
}

;;SETTER
static fn SecureSlotMeta_setState(SecureSlotMeta *m, u32 state)
{
    (*m).state = state;
}

;;GETTER
static u8 *SecureMemoryPool_mapping(const SecureMemoryPool *p)
{
    return (*p).mapping;
}

;;SETTER
static fn SecureMemoryPool_setMapping(SecureMemoryPool *p, u8 *m)
{
    (*p).mapping = m;
}

;;GETTER
static bytes SecureMemoryPool_mappingBytes(const SecureMemoryPool *p)
{
    return (*p).mappingBytes;
}

;;SETTER
static fn SecureMemoryPool_setMappingBytes(SecureMemoryPool *p, bytes b)
{
    (*p).mappingBytes = b;
}

;;GETTER
static u8 *SecureMemoryPool_payloadBase(const SecureMemoryPool *p)
{
    return (*p).payloadBase;
}

;;SETTER
static fn SecureMemoryPool_setPayloadBase(SecureMemoryPool *p, u8 *b)
{
    (*p).payloadBase = b;
}

;;GETTER
static bytes SecureMemoryPool_payloadBytes(const SecureMemoryPool *p)
{
    return (*p).payloadBytes;
}

;;SETTER
static fn SecureMemoryPool_setPayloadBytes(SecureMemoryPool *p, bytes b)
{
    (*p).payloadBytes = b;
}

;;GETTER
static bytes SecureMemoryPool_pageSize(const SecureMemoryPool *p)
{
    return (*p).pageSize;
}

;;SETTER
static fn SecureMemoryPool_setPageSize(SecureMemoryPool *p, bytes s)
{
    (*p).pageSize = s;
}

;;SETTER
static fn SecureMemoryPool_setMaxPages(SecureMemoryPool *p, bytes m)
{
    (*p).maxPages = m;
}

;;SETTER
static fn SecureMemoryPool_setUsedPages(SecureMemoryPool *p, bytes u)
{
    (*p).usedPages = u;
}

;;SETTER
static fn SecureMemoryPool_setExhaustionCount(SecureMemoryPool *p, u64 c)
{
    (*p).exhaustionCount = c;
}

;;GETTER
static bool SecureMemoryPool_live(const SecureMemoryPool *p)
{
    if(!p)
        return false;

    return (*p).live;
}

;;SETTER
static fn SecureMemoryPool_setLive(SecureMemoryPool *p, bool live)
{
    (*p).live = live;
}

;;GETTER
static SecureMemoryPool *SecureMemoryArena_pool(const SecureMemoryArena *a)
{
    return (*a).pool;
}

;;SETTER
static fn SecureMemoryArena_setPool(SecureMemoryArena *a, SecureMemoryPool *p)
{
    (*a).pool = p;
}

;;GETTER
static bytes SecureMemoryArena_arenaOffset(const SecureMemoryArena *a)
{
    return (*a).arenaOffset;
}

;;SETTER
static fn SecureMemoryArena_setArenaOffset(SecureMemoryArena *a, bytes off)
{
    (*a).arenaOffset = off;
}

;;GETTER
static bytes SecureMemoryArena_arenaBytes(const SecureMemoryArena *a)
{
    return (*a).arenaBytes;
}

;;SETTER
static fn SecureMemoryArena_setArenaBytes(SecureMemoryArena *a, bytes b)
{
    (*a).arenaBytes = b;
}

;;GETTER
static bytes SecureMemoryArena_bumpCursor(const SecureMemoryArena *a)
{
    return (*a).bumpCursor;
}

;;SETTER
static fn SecureMemoryArena_setBumpCursor(SecureMemoryArena *a, bytes c)
{
    (*a).bumpCursor = c;
}

;;GETTER
static SecureSlotMeta *SecureMemoryArena_slots(const SecureMemoryArena *a)
{
    return (*a).slots;
}

;;SETTER
static fn SecureMemoryArena_setSlots(SecureMemoryArena *a, SecureSlotMeta *s)
{
    (*a).slots = s;
}

;;GETTER
static u32 SecureMemoryArena_slotCapacity(const SecureMemoryArena *a)
{
    return (*a).slotCapacity;
}

;;SETTER
static fn SecureMemoryArena_setSlotCapacity(SecureMemoryArena *a, u32 cap)
{
    (*a).slotCapacity = cap;
}

;;GETTER
static u32 SecureMemoryArena_slotCount(const SecureMemoryArena *a)
{
    return (*a).slotCount;
}

;;SETTER
static fn SecureMemoryArena_setSlotCount(SecureMemoryArena *a, u32 count)
{
    (*a).slotCount = count;
}

;;GETTER
static u32 SecureMemoryArena_quarantineAt(const SecureMemoryArena *a, u32 idx)
{
    return (*a).quarantine[idx];
}

;;SETTER
static fn SecureMemoryArena_setQuarantineAt(SecureMemoryArena *a, u32 idx, u32 slot)
{
    (*a).quarantine[idx] = slot;
}

;;GETTER
static u32 SecureMemoryArena_quarantineHead(const SecureMemoryArena *a)
{
    return (*a).quarantineHead;
}

;;SETTER
static fn SecureMemoryArena_setQuarantineHead(SecureMemoryArena *a, u32 head)
{
    (*a).quarantineHead = head;
}

;;SETTER
static fn SecureMemoryArena_setQuarantineCount(SecureMemoryArena *a, u32 count)
{
    (*a).quarantineCount = count;
}

;;SETTER
static fn SecureMemoryArena_setExhaustionCount(SecureMemoryArena *a, u64 count)
{
    (*a).exhaustionCount = count;
}

;;GETTER
static bool SecureMemoryArena_live(const SecureMemoryArena *a)
{
    if(!a)
        return false;

    return (*a).live;
}

;;SETTER
static fn SecureMemoryArena_setLive(SecureMemoryArena *a, bool live)
{
    (*a).live = live;
}

/**
 * Maps an OS region of usableBytes bracketed by leading and trailing PROT_NONE
 * guard pages. Returns the base of the full mapping via outMapping and the
 * writable payload pointer via return value.
 * @param usableBytes writable region size (rounded up to pageSize)
 * @param pageSize    OS page quantum
 * @param outMapping  receives full mapping base
 * @param outTotal    receives full mapping byte count including guards
 * @return writable payload base, or nullptr on failure
 */
static u8 *mapGuardedRegion(bytes usableBytes, bytes pageSize, u8 **outMapping, bytes *outTotal)
{
    bytes alignedUsable = ((usableBytes + pageSize - 1) / pageSize) * pageSize;
    bytes totalBytes = alignedUsable + (2 * pageSize);

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    any raw = mmap(nullptr, totalBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if(raw == MAP_FAILED)
        return nullptr;

    u8 *mapping = raw;
    if(mprotect(mapping, pageSize, PROT_NONE) != 0)
    {
        (discard) munmap(mapping, totalBytes);
        return nullptr;
    }

    if(mprotect(mapping + pageSize + alignedUsable, pageSize, PROT_NONE) != 0)
    {
        (discard) munmap(mapping, totalBytes);
        return nullptr;
    }

    *outMapping = mapping;
    *outTotal = totalBytes;
    return mapping + pageSize;
#elif defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
    any raw = VirtualAlloc(nullptr, (SIZE_T) totalBytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if(!raw)
        return nullptr;

    u8 *mapping = (u8*) raw;
    DWORD oldProt = 0;

    if(!VirtualProtect(mapping, (SIZE_T) pageSize, PAGE_NOACCESS, &oldProt))
    {
        (discard) VirtualFree(mapping, 0, MEM_RELEASE);
        return nullptr;
    }

    if(!VirtualProtect(mapping + pageSize + alignedUsable, (SIZE_T) pageSize, PAGE_NOACCESS, &oldProt))
    {
        (discard) VirtualFree(mapping, 0, MEM_RELEASE);
        return nullptr;
    }

    *outMapping = mapping;
    *outTotal = totalBytes;
    return mapping + pageSize;
#else
    (discard) totalBytes;
    *outMapping = nullptr;
    *outTotal = 0;
    return nullptr;
#endif
}

/**
 * Unmaps a guarded OS region previously allocated by mapGuardedRegion.
 * @param mapping    base of full mapping
 * @param totalBytes total mapped byte count
 */
static fn unmapGuardedRegion(u8 *mapping, bytes totalBytes)
{
    if(!mapping || totalBytes <= 0)
        return;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    (discard) munmap(mapping, (size_t) totalBytes);
#elif defined(VEX_PLATFORM_WINDOWS_X86_64) || defined(VEX_PLATFORM_WINDOWS_ARM64)
    (discard) VirtualFree(mapping, 0, MEM_RELEASE);
#else
    (discard) mapping;
    (discard) totalBytes;
#endif
}

;;CONSTRUCTOR
/**
 * Returns a zeroed invalid SecureHandle.
 * @return invalid SecureHandle
 */
SecureHandle SecureHandle_zero()
{
    SecureHandle h;
    memset(&h, 0, sizeof(h));

    return h;
}

/**
 * Checks whether a SecureHandle has a non-zero generation.
 * @param self handle to check
 * @return true when generation is non-zero
 */
bool SecureHandle_isValid(SecureHandle self)
{
    return SecureHandle_gen(self) != 0u;
}

/**
 * Rounds byte count up to the 32-byte payload alignment floor.
 * @param n raw requested bytes
 * @return aligned byte count
 */
static bytes alignPayloadBytes(bytes n)
{
    bytes mask = (bytes) MEMORY_ALIGN_MASK;
    return (n + mask) & ~mask;
}

;;CONSTRUCTOR
/**
 * Allocates a guarded SecureMemoryPool with maxPages usable pages bracketed by
 * leading and trailing PROT_NONE guard pages.
 * @param maxPages hard page ceiling (> 0)
 * @return owned SecureMemoryPool pointer, or nullptr on failure
 */
SecureMemoryPool *SecureMemoryPool_1(bytes maxPages)
{
    if(maxPages <= 0)
    {
        THROW("SecureMemoryPool: maxPages must be > 0");
        return nullptr;
    }

    bytes pageSize = (bytes) MEMORY_PAGE_SIZE;
    bytes payloadBytes = maxPages * pageSize;

    u8 *payloadMapping = nullptr;
    bytes payloadTotal = 0;
    u8 *payloadBase = mapGuardedRegion(payloadBytes, pageSize, &payloadMapping, &payloadTotal);
    if(!payloadBase)
    {
        THROW("SecureMemoryPool: guarded payload mmap failed");
        return nullptr;
    }

    u8 *metaMapping = nullptr;
    bytes metaTotal = 0;
    u8 *metaBase = mapGuardedRegion((bytes) sizeof(SecureMemoryPool), pageSize, &metaMapping, &metaTotal);
    if(!metaBase)
    {
        unmapGuardedRegion(payloadMapping, payloadTotal);
        THROW("SecureMemoryPool: guarded metadata mmap failed");
        return nullptr;
    }

    SecureMemoryPool *pool = (SecureMemoryPool*) metaBase;
    memset(pool, 0, sizeof(SecureMemoryPool));
    SecureMemoryPool_setMapping(pool, payloadMapping);
    SecureMemoryPool_setMappingBytes(pool, payloadTotal);
    SecureMemoryPool_setPayloadBase(pool, payloadBase);
    SecureMemoryPool_setPayloadBytes(pool, payloadBytes);
    SecureMemoryPool_setPageSize(pool, pageSize);
    SecureMemoryPool_setMaxPages(pool, maxPages);
    SecureMemoryPool_setUsedPages(pool, 0);
    SecureMemoryPool_setExhaustionCount(pool, 0);
    SecureMemoryPool_setLive(pool, true);

    return pool;
}

;;CONSTRUCTOR
/**
 * Allocates a guarded SecureMemoryPool with the default 64-page ceiling.
 * @return owned SecureMemoryPool pointer, or nullptr on failure
 */
SecureMemoryPool *SecureMemoryPool_0()
{
    return SecureMemoryPool_1(DEFAULT_POOL_PAGES);
}

;;DECONSTRUCT
/**
 * Unmaps the entire guarded OS mapping and releases the SecureMemoryPool.
 * @param pool pool to destroy
 */
fn SecureMemoryPool_destroy(SecureMemoryPool *pool)
{
    if(!pool)
        return;

    bytes pageSize = SecureMemoryPool_pageSize(pool);
    u8 *payloadBase = SecureMemoryPool_payloadBase(pool);
    bytes payloadBytes = SecureMemoryPool_payloadBytes(pool);
    u8 *payloadMapping = SecureMemoryPool_mapping(pool);
    bytes payloadTotal = SecureMemoryPool_mappingBytes(pool);

    if(SecureMemoryPool_live(pool) && payloadBase && payloadBytes > 0)
        memset(payloadBase, 0, (size_t) payloadBytes);

    SecureMemoryPool_setLive(pool, false);
    unmapGuardedRegion(payloadMapping, payloadTotal);

    bytes alignedMeta = ((bytes) sizeof(SecureMemoryPool) + pageSize - 1) / pageSize * pageSize;
    u8 *metaMapping = ((u8*) pool) - pageSize;
    unmapGuardedRegion(metaMapping, alignedMeta + (2 * pageSize));
}

;;GETTER
/**
 * Reads the maximum page ceiling of pool.
 * @param self pool pointer
 * @return maxPages
 */
bytes SecureMemoryPool_maxPages(const SecureMemoryPool *self)
{
    if(!self)
        return 0;

    return (*self).maxPages;
}

;;GETTER
/**
 * Reads the number of pages currently committed to arenas.
 * @param self pool pointer
 * @return usedPages
 */
bytes SecureMemoryPool_usedPages(const SecureMemoryPool *self)
{
    if(!self)
        return 0;

    return (*self).usedPages;
}

;;GETTER
/**
 * Reads the number of refused pool allocations.
 * @param self pool pointer
 * @return exhaustionCount
 */
u64 SecureMemoryPool_exhaustionCount(const SecureMemoryPool *self)
{
    if(!self)
        return 0;

    return (*self).exhaustionCount;
}

;;CONSTRUCTOR
/**
 * Carves a SecureMemoryArena of maxPages from pool with out-of-band metadata.
 * @param pool     owning SecureMemoryPool
 * @param maxPages page budget for this arena
 * @return owned SecureMemoryArena pointer, or nullptr on exhaustion
 */
SecureMemoryArena *SecureMemoryArena_2(SecureMemoryPool *pool, bytes maxPages)
{
    if(!pool || !SecureMemoryPool_live(pool) || maxPages <= 0)
        return nullptr;

    bytes used = SecureMemoryPool_usedPages(pool);
    bytes limit = SecureMemoryPool_maxPages(pool);
    if(used + maxPages > limit)
    {
        SecureMemoryPool_setExhaustionCount(pool, SecureMemoryPool_exhaustionCount(pool) + 1u);
        THROW("SecureMemoryArena: SecureMemoryPool page budget exhausted");
        return nullptr;
    }

    bytes pageSize = SecureMemoryPool_pageSize(pool);
    bytes arenaMetaBytes = (bytes) sizeof(SecureMemoryArena);
    bytes slotsBytes = (bytes) (DEFAULT_SLOT_CAP * sizeof(SecureSlotMeta));
    bytes totalMetaReq = arenaMetaBytes + pageSize + slotsBytes;

    u8 *metaMapping = nullptr;
    bytes metaTotal = 0;
    u8 *metaBase = mapGuardedRegion(totalMetaReq, pageSize, &metaMapping, &metaTotal);
    if(!metaBase)
        return nullptr;

    memset(metaBase, 0, (size_t) (arenaMetaBytes + pageSize + slotsBytes));

    SecureMemoryArena *arena = (SecureMemoryArena*) metaBase;
    SecureSlotMeta *slots = (SecureSlotMeta*) (metaBase + pageSize);

    bytes arenaOffset = used * pageSize;
    bytes arenaBytes = maxPages * pageSize;

    SecureMemoryPool_setUsedPages(pool, used + maxPages);

    SecureMemoryArena_setPool(arena, pool);
    SecureMemoryArena_setArenaOffset(arena, arenaOffset);
    SecureMemoryArena_setArenaBytes(arena, arenaBytes);
    SecureMemoryArena_setBumpCursor(arena, 0);
    SecureMemoryArena_setSlots(arena, slots);
    SecureMemoryArena_setSlotCapacity(arena, DEFAULT_SLOT_CAP);
    SecureMemoryArena_setSlotCount(arena, 0);
    SecureMemoryArena_setQuarantineHead(arena, 0);
    SecureMemoryArena_setQuarantineCount(arena, 0);
    SecureMemoryArena_setExhaustionCount(arena, 0);
    SecureMemoryArena_setLive(arena, true);

    return arena;
}

;;DECONSTRUCT
/**
 * Releases out-of-band metadata for a SecureMemoryArena and wipes its payload slice.
 * @param arena arena to destroy
 */
fn SecureMemoryArena_destroy(SecureMemoryArena *arena)
{
    if(!arena)
        return;

    SecureMemoryPool *pool = SecureMemoryArena_pool(arena);
    bytes pageSize = SecureMemoryPool_pageSize(pool);

    if(pool && SecureMemoryPool_live(pool))
    {
        u8 *payloadBase = SecureMemoryPool_payloadBase(pool);
        if(payloadBase)
        {
            u8 *base = payloadBase + SecureMemoryArena_arenaOffset(arena);
            memset(base, 0, (size_t) SecureMemoryArena_arenaBytes(arena));
        }
    }

    SecureMemoryArena_setLive(arena, false);
    SecureMemoryArena_setSlots(arena, nullptr);

    bytes arenaMetaBytes = (bytes) sizeof(SecureMemoryArena);
    bytes slotsBytes = (bytes) (DEFAULT_SLOT_CAP * sizeof(SecureSlotMeta));
    bytes totalMetaReq = arenaMetaBytes + pageSize + slotsBytes;
    bytes alignedUsable = ((totalMetaReq + pageSize - 1) / pageSize) * pageSize;
    u8 *metaMapping = ((u8*) arena) - pageSize;
    unmapGuardedRegion(metaMapping, alignedUsable + (2 * pageSize));
}

/**
 * Pops the oldest quarantined slot when the quarantine ring is full so a
 * recycled slot has waited at least QUARANTINE_CAP frees before reuse.
 * @param arena   owning arena
 * @param outSlot receives recycled slot index
 * @return true if a quarantined slot was recycled
 */
static bool popQuarantineSlot(SecureMemoryArena *arena, u32 *outSlot)
{
    u32 qCount = SecureMemoryArena_quarantineCount(arena);
    if(qCount < QUARANTINE_CAP)
        return false;

    u32 head = SecureMemoryArena_quarantineHead(arena);
    u32 slot = SecureMemoryArena_quarantineAt(arena, head);
    SecureMemoryArena_setQuarantineHead(arena, (head + 1u) % QUARANTINE_CAP);
    SecureMemoryArena_setQuarantineCount(arena, qCount - 1u);
    *outSlot = slot;

    return true;
}

/**
 * Allocates numBytes inside arena and returns a generational SecureHandle.
 * @param arena    target SecureMemoryArena
 * @param typeId   caller type identifier
 * @param numBytes requested payload size in bytes
 * @return valid SecureHandle, or SecureHandle_zero() on refusal
 */
SecureHandle SecureMemoryArena_alloc(SecureMemoryArena *arena, u64 typeId, bytes numBytes)
{
    if(!arena || !SecureMemoryArena_live(arena) || numBytes <= 0)
        return SecureHandle_zero();

    bytes aligned = alignPayloadBytes(numBytes);
    SecureSlotMeta *slots = SecureMemoryArena_slots(arena);
    u32 recycledSlot = 0;

    if(popQuarantineSlot(arena, &recycledSlot))
    {
        SecureSlotMeta *meta = &slots[recycledSlot];
        if(SecureSlotMeta_length(meta) >= aligned)
        {
            SecureSlotMeta_setTypeId(meta, typeId);
            SecureSlotMeta_setState(meta, SECURE_SLOT_LIVE);

            SecureHandle h = SecureHandle_zero();
            SecureHandle_setSlot(&h, recycledSlot);
            SecureHandle_setGen(&h, SecureSlotMeta_gen(meta));

            return h;
        }

        SecureSlotMeta_setState(meta, SECURE_SLOT_FREE);
    }

    u32 slotCount = SecureMemoryArena_slotCount(arena);
    if(slotCount >= SecureMemoryArena_slotCapacity(arena))
    {
        SecureMemoryArena_setExhaustionCount(arena, SecureMemoryArena_exhaustionCount(arena) + 1u);
        THROW("SecureMemoryArena: out-of-band slot table exhausted");
        return SecureHandle_zero();
    }

    bytes bump = SecureMemoryArena_bumpCursor(arena);
    if(bump + aligned > SecureMemoryArena_arenaBytes(arena))
    {
        SecureMemoryArena_setExhaustionCount(arena, SecureMemoryArena_exhaustionCount(arena) + 1u);
        THROW("SecureMemoryArena: arena byte budget exhausted");
        return SecureHandle_zero();
    }

    SecureMemoryArena_setSlotCount(arena, slotCount + 1u);

    SecureSlotMeta *meta = &slots[slotCount];
    SecureSlotMeta_setTypeId(meta, typeId);
    SecureSlotMeta_setLength(meta, aligned);
    SecureSlotMeta_setOffset(meta, bump);

    u32 curGen = SecureSlotMeta_gen(meta);
    u32 nextGen = (curGen == 0u) ? 1u : curGen;
    SecureSlotMeta_setGen(meta, nextGen);
    SecureSlotMeta_setState(meta, SECURE_SLOT_LIVE);

    SecureMemoryArena_setBumpCursor(arena, bump + aligned);

    SecureHandle h = SecureHandle_zero();
    SecureHandle_setSlot(&h, slotCount);
    SecureHandle_setGen(&h, nextGen);

    return h;
}

/**
 * Resolves a generational SecureHandle to its 32-byte aligned payload pointer.
 * Rejects stale, freed, quarantined, or out-of-bounds handles.
 * @param arena  owning SecureMemoryArena
 * @param handle generational handle
 * @return payload pointer, or nullptr on invalid handle
 */
any SecureMemoryArena_resolve(const SecureMemoryArena *arena, SecureHandle handle)
{
    if(!arena || !SecureMemoryArena_live(arena) || !SecureHandle_isValid(handle))
        return nullptr;

    u32 slot = SecureHandle_slot(handle);
    if(slot >= SecureMemoryArena_slotCount(arena))
        return nullptr;

    const SecureSlotMeta *slots = SecureMemoryArena_slots(arena);
    const SecureSlotMeta *meta = &slots[slot];
    if(SecureSlotMeta_state(meta) != SECURE_SLOT_LIVE)
        return nullptr;

    if(SecureSlotMeta_gen(meta) != SecureHandle_gen(handle))
        return nullptr;

    SecureMemoryPool *pool = SecureMemoryArena_pool(arena);
    if(!pool || !SecureMemoryPool_live(pool))
        return nullptr;

    u8 *payloadBase = SecureMemoryPool_payloadBase(pool);
    if(!payloadBase)
        return nullptr;

    return payloadBase + SecureMemoryArena_arenaOffset(arena) + SecureSlotMeta_offset(meta);
}

/**
 * Zeroes the payload, advances slot generation, and moves the slot into FIFO
 * quarantine so stale handles and immediate UAFs fail closed.
 * @param arena  owning SecureMemoryArena
 * @param handle handle to release
 * @return true on free, false on stale/double-free
 */
bool SecureMemoryArena_free(SecureMemoryArena *arena, SecureHandle handle)
{
    if(!arena || !SecureMemoryArena_live(arena) || !SecureHandle_isValid(handle))
        return false;

    u32 slot = SecureHandle_slot(handle);
    if(slot >= SecureMemoryArena_slotCount(arena))
        return false;

    SecureSlotMeta *slots = SecureMemoryArena_slots(arena);
    SecureSlotMeta *meta = &slots[slot];
    if(SecureSlotMeta_state(meta) != SECURE_SLOT_LIVE)
        return false;

    if(SecureSlotMeta_gen(meta) != SecureHandle_gen(handle))
        return false;

    SecureMemoryPool *pool = SecureMemoryArena_pool(arena);
    if(pool && SecureMemoryPool_live(pool))
    {
        u8 *payloadBase = SecureMemoryPool_payloadBase(pool);
        if(payloadBase)
        {
            u8 *ptr = payloadBase + SecureMemoryArena_arenaOffset(arena) + SecureSlotMeta_offset(meta);
            memset(ptr, 0, (size_t) SecureSlotMeta_length(meta));
        }
    }

    u32 nextGen = SecureSlotMeta_gen(meta) + 1u;
    if(nextGen == 0u)
        nextGen = 1u;

    SecureSlotMeta_setGen(meta, nextGen);
    SecureSlotMeta_setState(meta, SECURE_SLOT_QUARANTINE);

    u32 qCount = SecureMemoryArena_quarantineCount(arena);
    u32 qHead = SecureMemoryArena_quarantineHead(arena);

    if(qCount < QUARANTINE_CAP)
    {
        u32 tail = (qHead + qCount) % QUARANTINE_CAP;
        SecureMemoryArena_setQuarantineAt(arena, tail, slot);
        SecureMemoryArena_setQuarantineCount(arena, qCount + 1u);
    }
    else
    {
        u32 evictedSlot = SecureMemoryArena_quarantineAt(arena, qHead);
        SecureSlotMeta_setState(&slots[evictedSlot], SECURE_SLOT_FREE);
        SecureMemoryArena_setQuarantineAt(arena, qHead, slot);
        SecureMemoryArena_setQuarantineHead(arena, (qHead + 1u) % QUARANTINE_CAP);
    }

    return true;
}

;;GETTER
/**
 * Reads the number of refused allocations in this arena.
 * @param self arena pointer
 * @return exhaustionCount
 */
u64 SecureMemoryArena_exhaustionCount(const SecureMemoryArena *self)
{
    if(!self)
        return 0;

    return (*self).exhaustionCount;
}

;;GETTER
/**
 * Reads how many slots are currently held in quarantine.
 * @param self arena pointer
 * @return quarantineCount
 */
u32 SecureMemoryArena_quarantineCount(const SecureMemoryArena *self)
{
    if(!self)
        return 0;

    return (*self).quarantineCount;
}
