#include "vex.h"
#include "nio/nio.h"

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SandcastlesMemory (sandcastles/nio/sandcastles_memory.c)
 * ============================================================================
 * Per-library MemoryArena owner for sandcastles, drawn from Relational
 * Engine's MemoryPool. Starts at zero OS pages and grows on demand until
 * teardown returns every page to the OS.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SandcastlesMemory (nio/sandcastles_memory.c)
 * ============================================================================
 * Lazily allocates and releases the single process-wide MemoryArena owned by
 * the sandcastles library.
 *
 * --FUNCTIONS----------------------------
 * public   Sandcastles_arena()            returns the library MemoryArena
 * public   Sandcastles_arenaShutdown()    destroys the arena and returns pages
 * ============================================================================
 */

static MemoryArena *s_sandcastlesArena = nullptr;

/**
 * Lazily initializes and returns the sandcastles MemoryArena.
 * @return sandcastles MemoryArena
 */
MemoryArena *Sandcastles_arena()
{
    if(!s_sandcastlesArena)
        s_sandcastlesArena = MemoryArena();

    return s_sandcastlesArena;
}

/**
 * Destroys the sandcastles MemoryArena and clears the cached pointer.
 */
fn Sandcastles_arenaShutdown()
{
    if(s_sandcastlesArena)
    {
        MemoryArena_destroy(s_sandcastlesArena);
        s_sandcastlesArena = nullptr;
    }
}
