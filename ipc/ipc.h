#ifndef SANDCASTLES_IPC_H
#define SANDCASTLES_IPC_H

#include "vex.h"

#define SANDCASTLES_IPC_MAX_PAYLOAD 65536u

;;CLASSNAME("IpcHeader")
/**
 * Wire header for framed messages over a sandcastles IPC channel.
 *
 * u32 tag    - application message tag
 * u32 length - payload length in bytes (<= SANDCASTLES_IPC_MAX_PAYLOAD)
 */
typedef struct IpcHeader {
    u32 tag;
    u32 length;
} IpcHeader;

;;CLASSNAME("IpcChannel")
/**
 * Bounded-wait framed Unix socketpair channel supporting SCM_RIGHTS fd passing
 * between a trusted broker parent and a sandboxed worker child.
 *
 * i32 fd    - OS socket descriptor (-1 when closed)
 * bool open - true while descriptor is active
 */
typedef struct IpcChannel {
    i32 fd;
    bool open;
} IpcChannel;

/**
 * Returns a closed zeroed IpcChannel.
 * @return closed IpcChannel
 */
IpcChannel IpcChannel_zero();

/**
 * Wraps an existing socket descriptor as an IpcChannel.
 * @param fd socket descriptor
 * @return initialized IpcChannel
 */
IpcChannel IpcChannel_fromFd(i32 fd);

/**
 * Creates a connected pair of IpcChannel endpoints with FD_CLOEXEC set.
 * @param outParent receives parent endpoint
 * @param outChild  receives child endpoint
 * @return true on success
 */
bool IpcChannel_pair(IpcChannel *outParent, IpcChannel *outChild);

;;GETTER
i32 IpcChannel_fd(const IpcChannel *self);

;;GETTER
bool IpcChannel_isOpen(const IpcChannel *self);

/**
 * Sends a framed message (tag + length + payload) with a bounded timeout.
 * @param self      open IpcChannel
 * @param tag       message type tag
 * @param payload   payload bytes (may be nullptr when length == 0)
 * @param length    payload byte count (<= SANDCASTLES_IPC_MAX_PAYLOAD)
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true when full frame was written
 */
bool IpcChannel_send(IpcChannel *self, u32 tag, const_any payload, u32 length, u32 timeoutMs);

/**
 * Receives a framed message with a bounded timeout.
 * @param self      open IpcChannel
 * @param outTag    receives message tag
 * @param outBuf    destination buffer for payload
 * @param cap       capacity of outBuf in bytes
 * @param outLen    receives actual payload length
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true when full frame was received within cap and timeout
 */
bool IpcChannel_recv(IpcChannel *self, u32 *outTag, any outBuf, u32 cap, u32 *outLen, u32 timeoutMs);

/**
 * Passes an open OS file descriptor across the channel via SCM_RIGHTS.
 * @param self      open IpcChannel
 * @param passFd    descriptor to transmit
 * @param tag       accompanying message tag
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true on success
 */
bool IpcChannel_sendFd(IpcChannel *self, i32 passFd, u32 tag, u32 timeoutMs);

/**
 * Receives an OS file descriptor passed via SCM_RIGHTS with a bounded timeout.
 * @param self      open IpcChannel
 * @param outFd     receives passed descriptor (-1 on failure)
 * @param outTag    receives accompanying message tag
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true when a valid descriptor was received
 */
bool IpcChannel_recvFd(IpcChannel *self, i32 *outFd, u32 *outTag, u32 timeoutMs);

/**
 * Closes an open IpcChannel.
 * @param self channel to close
 */
fn IpcChannel_close(IpcChannel *self);

#endif
