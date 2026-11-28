#include "vex.h"
#include "ipc/ipc.h"

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

;;DEFINITION
/**
 * ============================================================================
 * DEFINITION: IpcChannel (sandcastles/ipc/ipc_channel.c)
 * ============================================================================
 * Framed Unix socketpair transport for sandcastles broker-to-worker IPC.
 * Enforces bounded poll() timeouts on every read and write, rejects oversized
 * frames, and supports SCM_RIGHTS descriptor passing so a locked-down child
 * can receive pre-opened SecureFile handles from the trusted parent.
 * ============================================================================
 */

;;OVERVIEW
/**
 * ============================================================================
 * CLASS: IpcChannel (ipc/ipc_channel.c)
 * ============================================================================
 * Bounded-wait framed IPC channel with SCM_RIGHTS fd passing.
 *
 * --CONSTRUCTORS-------------------------
 * public   IpcChannel_zero()              closed channel
 * public   IpcChannel_fromFd(fd)          wraps existing socket fd
 * public   IpcChannel_pair(p, c)          creates connected socketpair
 *
 * --FUNCTIONS----------------------------
 * private  waitFdReady(fd, events, ms)    bounded poll() wait
 * private  writeExact(fd, buf, n, ms)     bounded full write loop
 * private  readExact(fd, buf, n, ms)      bounded full read loop
 * public   IpcChannel_send(...)           framed send
 * public   IpcChannel_recv(...)           framed receive
 * public   IpcChannel_sendFd(...)         SCM_RIGHTS fd send
 * public   IpcChannel_recvFd(...)         SCM_RIGHTS fd receive
 * public   IpcChannel_close(self)         closes fd and resets state
 *
 * --GETTERS------------------------------
 * public   IpcChannel_fd(self)            returns fd or -1
 * public   IpcChannel_isOpen(self)        returns live open state
 * ============================================================================
 */

;;SETTER
static fn IpcChannel_setFd(IpcChannel *self, i32 fd)
{
    (*self).fd = fd;
}

;;SETTER
static fn IpcChannel_setOpen(IpcChannel *self, bool open)
{
    (*self).open = open;
}

;;GETTER
static u32 IpcHeader_tag(const IpcHeader *h)
{
    return (*h).tag;
}

;;SETTER
static fn IpcHeader_setTag(IpcHeader *h, u32 tag)
{
    (*h).tag = tag;
}

;;GETTER
static u32 IpcHeader_length(const IpcHeader *h)
{
    return (*h).length;
}

;;SETTER
static fn IpcHeader_setLength(IpcHeader *h, u32 length)
{
    (*h).length = length;
}

;;CONSTRUCTOR
/**
 * Returns a closed zeroed IpcChannel.
 * @return closed IpcChannel
 */
IpcChannel IpcChannel_zero()
{
    IpcChannel ch;
    memset(&ch, 0, sizeof(ch));
    IpcChannel_setFd(&ch, -1);

    return ch;
}

;;CONSTRUCTOR
/**
 * Wraps an existing socket descriptor as an IpcChannel.
 * @param fd OS socket descriptor
 * @return initialized IpcChannel
 */
IpcChannel IpcChannel_fromFd(i32 fd)
{
    IpcChannel ch = IpcChannel_zero();
    if(fd < 0)
        return ch;

    IpcChannel_setFd(&ch, fd);
    IpcChannel_setOpen(&ch, true);

    return ch;
}

/**
 * Creates a connected AF_UNIX socketpair with FD_CLOEXEC and SO_NOSIGPIPE
 * (on Apple targets) so broken workers never raise SIGPIPE in the parent.
 * @param outParent receives parent endpoint
 * @param outChild  receives child endpoint
 * @return true on success
 */
bool IpcChannel_pair(IpcChannel *outParent, IpcChannel *outChild)
{
    if(!outParent || !outChild)
        return false;

    *outParent = IpcChannel_zero();
    *outChild = IpcChannel_zero();

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fds[2];
    fds[0] = -1;
    fds[1] = -1;

    if(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
    {
        THROW("IpcChannel_pair: socketpair failed");
        return false;
    }

    (discard) fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (discard) fcntl(fds[1], F_SETFD, FD_CLOEXEC);

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64)
    i32 one = 1;
    (discard) setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t) sizeof(one));
    (discard) setsockopt(fds[1], SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t) sizeof(one));
#endif

    *outParent = IpcChannel_fromFd(fds[0]);
    *outChild = IpcChannel_fromFd(fds[1]);
    return true;
#else
    return false;
#endif
}

;;GETTER
/**
 * Returns the underlying socket descriptor, or -1 when closed.
 * @param self IpcChannel pointer
 * @return socket fd or -1
 */
i32 IpcChannel_fd(const IpcChannel *self)
{
    if(!self || !(*self).open)
        return -1;

    return (*self).fd;
}

;;GETTER
/**
 * Returns whether the channel currently holds an open descriptor.
 * @param self IpcChannel pointer
 * @return true when open
 */
bool IpcChannel_isOpen(const IpcChannel *self)
{
    if(!self)
        return false;

    return (*self).open;
}

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
/**
 * Waits up to timeoutMs for fd to become ready for the requested poll events.
 * @param fd        socket descriptor
 * @param events    POLLIN or POLLOUT
 * @param timeoutMs bounded timeout in milliseconds
 * @return true when ready before timeout
 */
static bool waitFdReady(i32 fd, i16 events, u32 timeoutMs)
{
    struct pollfd pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = fd;
    pfd.events = events;

    i32 rc = (i32) poll(&pfd, 1, (i32) timeoutMs);
    if(rc <= 0)
        return false;

    if((pfd.revents & (POLLERR | POLLNVAL)) != 0)
        return false;

    return (pfd.revents & events) != 0;
}

/**
 * Writes exactly len bytes to fd using bounded poll waits.
 * @param fd        socket descriptor
 * @param data      source bytes
 * @param len       byte count to write
 * @param timeoutMs per-step bounded timeout in milliseconds
 * @return true when all len bytes were written
 */
static bool writeExact(i32 fd, const u8 *data, bytes len, u32 timeoutMs)
{
    bytes sent = 0;
    while(sent < len)
    {
        if(!waitFdReady(fd, POLLOUT, timeoutMs))
            return false;

        bytes n = (bytes) write(fd, data + sent, (size_t) (len - sent));
        if(n <= 0)
        {
            if(n < 0 && errno == EINTR)
                continue;

            return false;
        }

        sent += n;
    }

    return true;
}

/**
 * Reads exactly len bytes from fd using bounded poll waits.
 * @param fd        socket descriptor
 * @param data      destination buffer
 * @param len       byte count to read
 * @param timeoutMs per-step bounded timeout in milliseconds
 * @return true when all len bytes were read
 */
static bool readExact(i32 fd, u8 *data, bytes len, u32 timeoutMs)
{
    bytes got = 0;
    while(got < len)
    {
        if(!waitFdReady(fd, POLLIN, timeoutMs))
            return false;

        bytes n = (bytes) read(fd, data + got, (size_t) (len - got));
        if(n <= 0)
        {
            if(n < 0 && errno == EINTR)
                continue;

            return false;
        }

        got += n;
    }

    return true;
}
#endif

/**
 * Sends a framed message (IpcHeader + payload) with a bounded timeout.
 * @param self      open IpcChannel
 * @param tag       message tag
 * @param payload   payload bytes (may be nullptr when length == 0)
 * @param length    payload length (<= SANDCASTLES_IPC_MAX_PAYLOAD)
 * @param timeoutMs bounded timeout in milliseconds
 * @return true when full frame was transmitted
 */
bool IpcChannel_send(IpcChannel *self, u32 tag, const_any payload, u32 length, u32 timeoutMs)
{
    if(!self || !IpcChannel_isOpen(self) || length > SANDCASTLES_IPC_MAX_PAYLOAD)
        return false;

    if(length > 0u && !payload)
        return false;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = IpcChannel_fd(self);
    IpcHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    IpcHeader_setTag(&hdr, tag);
    IpcHeader_setLength(&hdr, length);

    if(!writeExact(fd, (const u8*) &hdr, (bytes) sizeof(hdr), timeoutMs))
        return false;

    if(length > 0u)
    {
        if(!writeExact(fd, (const u8*) payload, (bytes) length, timeoutMs))
            return false;
    }

    return true;
#else
    (discard) tag;
    (discard) timeoutMs;
    return false;
#endif
}

/**
 * Receives a framed message with a bounded timeout, failing closed if the
 * incoming length exceeds cap or SANDCASTLES_IPC_MAX_PAYLOAD.
 * @param self      open IpcChannel
 * @param outTag    receives message tag
 * @param outBuf    destination payload buffer
 * @param cap       capacity of outBuf in bytes
 * @param outLen    receives payload length
 * @param timeoutMs bounded timeout in milliseconds
 * @return true on complete bounded receive
 */
bool IpcChannel_recv(IpcChannel *self, u32 *outTag, any outBuf, u32 cap, u32 *outLen, u32 timeoutMs)
{
    if(!self || !IpcChannel_isOpen(self) || !outTag || !outLen)
        return false;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = IpcChannel_fd(self);
    IpcHeader hdr;
    memset(&hdr, 0, sizeof(hdr));

    if(!readExact(fd, (u8*) &hdr, (bytes) sizeof(hdr), timeoutMs))
        return false;

    u32 len = IpcHeader_length(&hdr);
    if(len > SANDCASTLES_IPC_MAX_PAYLOAD || len > cap)
        return false;

    if(len > 0u)
    {
        if(!outBuf)
            return false;

        if(!readExact(fd, (u8*) outBuf, (bytes) len, timeoutMs))
            return false;
    }

    *outTag = IpcHeader_tag(&hdr);
    *outLen = len;
    return true;
#else
    (discard) outBuf;
    (discard) cap;
    (discard) timeoutMs;
    return false;
#endif
}

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
;;SETTER
static fn setCmsgRights(struct cmsghdr *cmsg)
{
    (*cmsg).cmsg_level = SOL_SOCKET;
    (*cmsg).cmsg_type = SCM_RIGHTS;
    (*cmsg).cmsg_len = (socklen_t) CMSG_LEN(sizeof(i32));
}

;;GETTER
static bool isCmsgRights(const struct cmsghdr *cmsg)
{
    return (*cmsg).cmsg_level == SOL_SOCKET && (*cmsg).cmsg_type == SCM_RIGHTS;
}
#endif

/**
 * Transmits passFd across the Unix socketpair via SCM_RIGHTS ancillary data.
 * @param self      open IpcChannel
 * @param passFd    valid OS file descriptor to pass
 * @param tag       accompanying u32 message tag
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true on success
 */
bool IpcChannel_sendFd(IpcChannel *self, i32 passFd, u32 tag, u32 timeoutMs)
{
    if(!self || !IpcChannel_isOpen(self) || passFd < 0)
        return false;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = IpcChannel_fd(self);
    if(!waitFdReady(fd, POLLOUT, timeoutMs))
        return false;

    struct iovec iov;
    memset(&iov, 0, sizeof(iov));
    iov.iov_base = &tag;
    iov.iov_len = sizeof(tag);

    u8 ctrlBuf[CMSG_SPACE(sizeof(i32))];
    memset(ctrlBuf, 0, sizeof(ctrlBuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrlBuf;
    msg.msg_controllen = (socklen_t) sizeof(ctrlBuf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if(!cmsg)
        return false;

    setCmsgRights(cmsg);
    memcpy(CMSG_DATA(cmsg), &passFd, sizeof(passFd));

    bytes rc = (bytes) sendmsg(fd, &msg, 0);
    return rc == (bytes) sizeof(tag);
#else
    (discard) tag;
    (discard) timeoutMs;
    return false;
#endif
}

/**
 * Receives an OS file descriptor passed via SCM_RIGHTS with a bounded timeout.
 * @param self      open IpcChannel
 * @param outFd     receives passed descriptor (-1 on failure)
 * @param outTag    receives accompanying u32 tag
 * @param timeoutMs bounded poll timeout in milliseconds
 * @return true when a valid descriptor was received
 */
bool IpcChannel_recvFd(IpcChannel *self, i32 *outFd, u32 *outTag, u32 timeoutMs)
{
    if(!self || !IpcChannel_isOpen(self) || !outFd || !outTag)
        return false;

    *outFd = -1;
    *outTag = 0u;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = IpcChannel_fd(self);
    if(!waitFdReady(fd, POLLIN, timeoutMs))
        return false;

    u32 tag = 0u;
    struct iovec iov;
    memset(&iov, 0, sizeof(iov));
    iov.iov_base = &tag;
    iov.iov_len = sizeof(tag);

    u8 ctrlBuf[CMSG_SPACE(sizeof(i32))];
    memset(ctrlBuf, 0, sizeof(ctrlBuf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrlBuf;
    msg.msg_controllen = (socklen_t) sizeof(ctrlBuf);

    bytes rc = (bytes) recvmsg(fd, &msg, 0);
    if(rc != (bytes) sizeof(tag))
        return false;

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if(!cmsg)
        return false;

    if(!isCmsgRights(cmsg))
        return false;

    i32 recvFd = -1;
    memcpy(&recvFd, CMSG_DATA(cmsg), sizeof(recvFd));
    if(recvFd < 0)
        return false;

    (discard) fcntl(recvFd, F_SETFD, FD_CLOEXEC);
    *outFd = recvFd;
    *outTag = tag;
    return true;
#else
    (discard) timeoutMs;
    return false;
#endif
}

;;DECONSTRUCT
/**
 * Closes an open IpcChannel and resets its descriptor.
 * @param self channel to close
 */
fn IpcChannel_close(IpcChannel *self)
{
    if(!self)
        return;

#if defined(VEX_PLATFORM_APPLE_SILICON) || defined(VEX_PLATFORM_APPLE_X86_64) || defined(VEX_PLATFORM_LINUX_X86_64) || defined(VEX_PLATFORM_LINUX_ARM64)
    i32 fd = IpcChannel_fd(self);
    if(IpcChannel_isOpen(self) && fd >= 0)
        (discard) close(fd);
#endif

    IpcChannel_setFd(self, -1);
    IpcChannel_setOpen(self, false);
}
