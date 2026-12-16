#if !defined(CDISCORD_POSIX_H) && !defined(_WIN32)
#define CDISCORD_POSIX_H

#define SOCKOPT_TIMEOUT_RECV(sock_fd, secs, failed) do {\
    struct timeval tval = {0}; \
    tval.tv_sec = (secs); \
    i64 res = (i64)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, &tval, sizeof(tval)); \
    (failed) = (u8)(res >= 0); \
} while (0)

#include "constants.h"
#include "types.h"

#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define ALIGN(n) __attribute__((aligned(n)))
#define PACKED __attribute__((packed))
#define PRINTF_LIKE(idx, p) __attribute__((format(printf, idx, p)))

#define GET_ERROR_CODE (errno)
#define THREAD_LOCAL __thread

typedef struct timespec tspec;

typedef struct {
    tspec start;
    tspec end;
} Timer;

typedef const u8 *packet_t;
typedef u8       *answer_t;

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

#endif
