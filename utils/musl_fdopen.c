#ifdef _WIN32
static inline int not_empty(void) { return 0; }

#else

// === fdopen reimplementation for stack use ===
#include "types.h"
#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static u64 s_stdio_read(StackFile *file, u8 *buf, u64 len) {
    for (;;) {
        i64 read_bytes = read(file->fd, buf, len);
        if (read_bytes > 0) { return (u64)read_bytes; }
        if (read_bytes == 0) {
            file->flags |= S_F_EOF;
            return 0;
        }

        if (errno == EINTR) { continue; }
        file->flags |= S_F_ERR;
        return 0;
    }
}

static u64 s_stdio_write(StackFile *file, const u8 *buf, u64 len) {
    u64 done = 0;
    while (done < len) {
        i64 wrote_bytes = write(file->fd, buf + done, len - done);
        if (wrote_bytes > 0) {
            done += (u64)wrote_bytes;
            continue;
        }

        if (wrote_bytes < 0 && errno == EINTR) { continue; }
        file->flags |= S_F_ERR;
        break;
    }

    return done;
}

static off_t s_stdio_seek(StackFile *file, off_t offset, i32 whence) {
    off_t off = lseek(file->fd, offset, whence);
    if (off == (off_t)-1) { file->flags |= S_F_ERR; }
    return off;
}

static i32 s_stdio_close(StackFile *file) {
    i32 rcode = 0;
    if ((file->flags & S_F_OWNS) && file->fd >= 0) {
        if (close(file->fd) != 0) { rcode = -1; }
    }

    return rcode;
}

static inline i32 parse_mode_flags(const char *restrict mode, i32 *out_flags, u8 *out_cloexec) {
    int flags = 0;
    if (!mode || !*mode) {
        errno = EINVAL;
        return -1;
    }

    /* Check for valid initial mode character */
    if (!strchr("rwae+", *mode)) {
        errno = EINVAL;
        return 0;
    }

    switch (*mode++) {
        case 'r': flags = S_F_NOWR; break;
        case 'w': flags = S_F_NORD; break;
        case 'a': flags = S_F_NORD | S_F_APP; break;
        default: errno = EINVAL; return -1;
    }

    u8 cloexec = 0;
    for (const char *chr = mode + 1; *chr; chr++) {
        switch (*chr) {
            case 'b': break;
            case 'e': cloexec = 1; break;
            case '+': flags &= ~(S_F_NORD | S_F_NOWR); break;
            default: errno = EINVAL; return -1;
        }
    }

    if (out_cloexec != NULL) { *out_cloexec = cloexec; }
    if (out_flags != NULL) { *out_flags = flags; }
    return 0;
}

i32 fdopen_stack(StackFile *restrict file, i32 fdesc, const char *restrict mode, u8 *buf, u64 bufsize) {
    struct winsize wsz;

    i32 flags;
    i32 fl_other;
    u8  cloexec;

    if (fdesc < 0) {
        errno = EBADF;
        return -1;
    }

    if (parse_mode_flags(mode, &flags, &cloexec) < 0) {
        errno = EBADF;
        return -1;
    }

    /* Apply close-on-exec */
    if (strchr(mode, 'e')) {
        i32 fdflags = fcntl(fdesc, F_GETFD);
        if (fdflags == -1 || fcntl(fdesc, F_SETFD, fdflags | FD_CLOEXEC) == -1) {
            errno = EBADF;
            return -1;
        }
    }

    fl_other = fcntl(fdesc, F_GETFL);
    if (fl_other == -1) {
        errno = EBADF;
        return -1;
    }

    if ((flags & S_F_APP) && !(fl_other & O_APPEND)) {
        if (fcntl(fdesc, F_SETFD, fl_other | O_APPEND) == -1) {
            errno = EBADF;
            return -1;
        }
    }

    file->buf      = buf;
    file->fd       = fdesc;
    file->buf_size = bufsize;
    file->flags    = flags | S_F_PERM;
    file->lbf      = -1;

    /* Activate line buffered mode for terminals */
    if (!(file->flags & S_F_NOWR)) {
        if (ioctl(fdesc, TIOCGWINSZ, &wsz) == 0) { file->lbf = '\n'; }
    }

    /* Initialize op ptrs. No problem if some are unneeded. */
    file->read  = s_stdio_read;
    file->write = s_stdio_write;
    file->seek  = s_stdio_seek;
    file->close = s_stdio_close;

    return 0;
}

#endif
