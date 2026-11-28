#include "vex.h"
#include "io/io.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <fcntl.h>
#include <unistd.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: SecureFile (sandcastles/io/secure_file.c)
 * ============================================================================
 * Policy-checked file wrapper for sandcastles. Confines opens to policy-owned
 * directory descriptors via openat() with O_NOFOLLOW and O_CLOEXEC so symlink
 * swaps and TOCTOU path races fail closed inside the kernel, or wraps
 * pre-opened descriptors inherited from a trusted parent broker.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: SecureFile (io/secure_file.c)
 * ============================================================================
 * Capability-gated file descriptor wrapper preventing path traversal, symlink
 * escapes, and unauthorized filesystem access.
 *
 * --CONSTRUCTORS-------------------------
 * public   SecureFile_zero()              closed zeroed handle
 * public   SecureFile_fromFd(fd, mode)    wraps inherited broker fd
 * public   SecureFile_open(pol, path, m)  openat + O_NOFOLLOW policy open
 *
 * --FUNCTIONS----------------------------
 * private  hasTraversalOrSlash(rel)       rejects "..", leading/nested "/"
 * private  stripPrefix(path, prefix)      returns relative suffix or nullptr
 * public   SecureFile_read(self, b, max)  bounded read
 * public   SecureFile_close(self)         closes fd and resets state
 *
 * --GETTERS------------------------------
 * public   SecureFile_fd(self)            returns fd or -1
 * public   SecureFile_isOpen(self)        returns live open state
 * public   SecureFile_isBrokered(self)    returns brokered flag
 * ============================================================================
 */

;;SETTER
static fn SecureFile_setFd(SecureFile *self, i32 fd)
{
    (*self).fd = fd;
}

;;SETTER
static fn SecureFile_setMode(SecureFile *self, u32 mode)
{
    (*self).mode = mode;
}

;;SETTER
static fn SecureFile_setOpen(SecureFile *self, bool open)
{
    (*self).open = open;
}

;;SETTER
static fn SecureFile_setBrokered(SecureFile *self, bool brokered)
{
    (*self).brokered = brokered;
}

/**
 * Rejects empty names, ".." traversal, and nested "/" separators so openat()
 * only resolves a single leaf entry inside the anchored directory descriptor.
 * @param rel relative filename inside the anchored directory
 * @return true when rel is unsafe
 */
static bool hasTraversalOrSlash(string rel)
{
    if(!rel || rel[0] == '\0')
        return true;

    for(bytes i = 0; rel[i] != '\0'; i++)
    {
        if(rel[i] == '/')
            return true;

        if(rel[i] == '.' && rel[i + 1] == '.')
            return true;
    }

    return false;
}

/**
 * Strips prefix from path and returns the remaining relative suffix, or
 * nullptr when path does not begin with prefix.
 * @param path   full candidate path
 * @param prefix expected leading prefix
 * @return suffix pointer inside path, or nullptr
 */
static string stripPrefix(string path, string prefix)
{
    if(!path || !prefix)
        return nullptr;

    bytes i = 0;
    while(prefix[i] != '\0')
    {
        if(path[i] != prefix[i])
            return nullptr;

        i++;
    }

    return path + i;
}

;;CONSTRUCTOR
/**
 * Returns a closed zeroed SecureFile.
 * @return closed SecureFile
 */
SecureFile SecureFile_zero()
{
    SecureFile file;
    memset(&file, 0, sizeof(file));
    SecureFile_setFd(&file, -1);

    return file;
}

;;CONSTRUCTOR
/**
 * Wraps an already-opened descriptor inherited from a trusted parent broker.
 * @param fd   inherited file descriptor
 * @param mode SecureFileMode bitmask
 * @return wrapped SecureFile
 */
SecureFile SecureFile_fromFd(i32 fd, u32 mode)
{
    SecureFile file = SecureFile_zero();
    if(fd < 0)
        return file;

    SecureFile_setFd(&file, fd);
    SecureFile_setMode(&file, mode);
    SecureFile_setOpen(&file, true);
    SecureFile_setBrokered(&file, true);

    return file;
}

;;CONSTRUCTOR
/**
 * Opens path only when policy permits it, anchoring the lookup to the allowed
 * directory descriptor via openat() with O_NOFOLLOW | O_CLOEXEC so symlink
 * escapes and TOCTOU swaps fail closed in the kernel.
 * @param policy active SandboxPolicy
 * @param path   target path under /tmp/ or /private/tmp/
 * @param mode   SecureFileMode requested
 * @return opened SecureFile, or closed SecureFile_zero() on denial
 */
SecureFile SecureFile_open(const SandboxPolicy *policy, string path, u32 mode)
{
    if(!SandboxPolicy_isValid(policy) || !path)
        return SecureFile_zero();

    if(mode != SECURE_FILE_READ)
    {
        THROW("SecureFile_open: write mode denied by policy");
        return SecureFile_zero();
    }

    u32 caps = SandboxPolicy_capabilities(policy);
    bool allowTmp = (caps & SANDBOX_CAP_FS_READ_TMP) != 0u;
    if(!allowTmp)
        return SecureFile_zero();

    string rel = stripPrefix(path, "/private/tmp/");
    if(!rel)
        rel = stripPrefix(path, "/tmp/");

    if(!rel || hasTraversalOrSlash(rel))
    {
        THROW("SecureFile_open: rejected path outside allowed leaf directory");
        return SecureFile_zero();
    }

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    string anchorDir = "/tmp";
#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
    anchorDir = "/private/tmp";
#endif

    i32 dirFd = (i32) open(anchorDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if(dirFd < 0)
        return SecureFile_zero();

    i32 fd = (i32) openat(dirFd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    (discard) close(dirFd);

    if(fd < 0)
        return SecureFile_zero();

    SecureFile file = SecureFile_zero();
    SecureFile_setFd(&file, fd);
    SecureFile_setMode(&file, mode);
    SecureFile_setOpen(&file, true);
    SecureFile_setBrokered(&file, false);

    return file;
#else
    return SecureFile_zero();
#endif
}

;;GETTER
/**
 * Returns the underlying OS file descriptor, or -1 if closed.
 * @param self SecureFile pointer
 * @return file descriptor or -1
 */
i32 SecureFile_fd(const SecureFile *self)
{
    if(!self || !(*self).open)
        return -1;

    return (*self).fd;
}

;;GETTER
/**
 * Returns whether the SecureFile currently holds an open descriptor.
 * @param self SecureFile pointer
 * @return true when open
 */
bool SecureFile_isOpen(const SecureFile *self)
{
    if(!self)
        return false;

    return (*self).open;
}

;;GETTER
/**
 * Returns whether the descriptor was inherited from a trusted parent broker.
 * @param self SecureFile pointer
 * @return true when brokered
 */
bool SecureFile_isBrokered(const SecureFile *self)
{
    if(!self)
        return false;

    return (*self).brokered;
}

/**
 * Reads up to maxBytes from an open SecureFile into buf.
 * @param self     open SecureFile
 * @param buf      destination buffer
 * @param maxBytes maximum bytes to read
 * @return bytes read, or -1 on error
 */
bytes SecureFile_read(SecureFile *self, u8 *buf, bytes maxBytes)
{
    if(!self || !SecureFile_isOpen(self) || !buf || maxBytes <= 0)
        return -1;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    return (bytes) read(SecureFile_fd(self), buf, (size_t) maxBytes);
#else
    return -1;
#endif
}

;;DECONSTRUCT
/**
 * Closes an open SecureFile and clears its descriptor.
 * @param self SecureFile to close
 */
fn SecureFile_close(SecureFile *self)
{
    if(!self)
        return;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = SecureFile_fd(self);
    if(SecureFile_isOpen(self) && fd >= 0)
        (discard) close(fd);
#endif

    SecureFile_setFd(self, -1);
    SecureFile_setOpen(self, false);
}
