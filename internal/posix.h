#ifndef CDISCORD_POSIX_H
#define CDISCORD_POSIX_H

#ifdef _WIN32
#include "notempty.h"
static inline int not_empty(void) { return 0; }

#else

#include "constants.h"
#include "types.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define ALIGN(n) __attribute__((aligned(n)))
#define PACKED __attribute__((packed))

#define GET_ERROR_CODE (errno)
#define THREAD_LOCAL __thread

typedef struct timespec tspec;
typedef struct {
    tspec start;
    tspec end;
} Timer;

typedef const u8 *packet_t;
typedef u8       *answer_t;

static inline void        secure_wipe(void *ptr, size_t len) { explicit_bzero(ptr, len); }
static inline const char *get_error_string(int errnum) { return strerror(errnum); }

static inline double get_clk_ns(tspec *start, tspec *end) {
    return ((double)(end->tv_sec - start->tv_sec) * ONE_BILLION) + (double)(end->tv_nsec - start->tv_nsec);
}

static inline u8 sock_create_fail(sock_type_t sock_fd) { return (sock_fd == -1); }
static inline u8 sock_recv_fail(i64 recvd) { return (recvd < 0); }
static inline u8 sock_conn_fail(i32 retcode) { return (retcode < 0); }

static inline i32 init_sock_frame(void) { return 0; }

static inline void sock_close(sock_type_t sock_fd) { close(sock_fd); }
static inline void destroy_sock_frame(void) {}

static inline i64 sock_recv(sock_type_t sock_fd, void *buf, u64 len, i32 flags) { // clang-format off
    return (i64)recv(sock_fd, buf, len, flags);
} // clang-format on

static inline i64 sock_recvfrom(sock_type_t sock_fd, void *buf, u64 len, i32 flags, struct sockaddr *from, socklen_t *fromlen) {
    return (i64)recvfrom(sock_fd, buf, len, flags, from, fromlen);
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline u8 sockopt_timeout_recv(sock_type_t sock_fd, u64 secs) {
    struct timeval tval;
    tval.tv_sec  = (time_t)secs;
    tval.tv_usec = 0;

    i64 res = (i64)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tval, sizeof(tval));
    return res >= 0;
}

#endif
#endif
