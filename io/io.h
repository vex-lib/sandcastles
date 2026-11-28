#ifndef SANDCASTLES_IO_H
#define SANDCASTLES_IO_H

#include "vex.h"
#include "policy/policy.h"

/**
 * Access mode flags for SecureFile operations.
 */
typedef enum SecureFileMode {
    SECURE_FILE_READ = 1,
    SECURE_FILE_WRITE = 2,
} SecureFileMode;

;;CLASSNAME("SecureFile")
/**
 * Policy-gated or brokered file descriptor wrapper. Rejects path traversal
 * and unauthorized paths before touching OS file syscalls.
 *
 * i32 fd        - OS file descriptor (-1 when closed)
 * u32 mode      - SecureFileMode bitmask
 * bool open     - true when fd is live
 * bool brokered - true when fd was inherited from a trusted parent
 */
typedef struct SecureFile {
    i32 fd;
    u32 mode;
    bool open;
    bool brokered;
} SecureFile;

/**
 * Returns a closed zeroed SecureFile value.
 * @return closed SecureFile
 */
SecureFile SecureFile_zero();

/**
 * Wraps a pre-opened descriptor handed over by a trusted broker parent.
 * @param fd   inherited file descriptor
 * @param mode SecureFileMode bitmask
 * @return initialized SecureFile
 */
SecureFile SecureFile_fromFd(i32 fd, u32 mode);

/**
 * Opens path only if policy permits the path and requested mode, rejecting
 * traversal ("..") and unauthorized locations before issuing open().
 * @param policy active SandboxPolicy
 * @param path   filesystem path to check and open
 * @param mode   SecureFileMode requested
 * @return open SecureFile, or SecureFile_zero() on policy denial
 */
SecureFile SecureFile_open(const SandboxPolicy *policy, string path, u32 mode);

;;GETTER
i32 SecureFile_fd(const SecureFile *self);

;;GETTER
bool SecureFile_isOpen(const SecureFile *self);

;;GETTER
bool SecureFile_isBrokered(const SecureFile *self);

/**
 * Reads up to maxBytes from an open SecureFile into buf.
 * @param self     open SecureFile
 * @param buf      destination buffer
 * @param maxBytes maximum bytes to read
 * @return bytes read, or -1 on error
 */
bytes SecureFile_read(SecureFile *self, u8 *buf, bytes maxBytes);

/**
 * Closes an open SecureFile and resets its descriptor.
 * @param self SecureFile to close
 */
fn SecureFile_close(SecureFile *self);

#endif
