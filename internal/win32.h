#include "types.h"

#ifndef _MSC_VER
__attribute__((unused)) static u64 not_empty_win32(void);
#endif

#if !defined(CDISCORD_WIN32_H) && defined(_WIN32)
#define CDISCORD_WIN32_H

#define PRINTF_LIKE(idx, p)
#define ALIGN(n) __declspec(align(n))

#define GET_ERROR_CODE (WSAGetLastError())
#define THREAD_LOCAL __declspec(thread)

#define WIN32_LEAN_AND_MEAN
#include "types.h"

#include <Windows.h>
#include <intrin.h>

typedef struct {
    LARGE_INTEGER start;
    LARGE_INTEGER end;
    LARGE_INTEGER freq;
} Timer;

typedef struct {
    u64 t0, t1, t2, t3;
} Helper4u64;

typedef const char *packet_t;
typedef char       *answer_t;
typedef char       *timeout_t;

#pragma comment(lib, "ws2_32.lib")
#include <WinSock2.h>

#define RSOCK_TYPE SOCK_DGRAM

#define SOCK_RECV(sock_fd, buf, len, flags) \
    recv((sock_fd), (char *)(buf), (i32)(len), (flags))

#define SOCKOPT_TIMEOUT_RECV(sock_fd, secs, failed) do {\
    DWORD timeout_ms = (secs) * 1000; \
    i64 res = (i64)(setsockopt((sock_fd), SOL_SOCKET, SO_RCVTIMEO, (const char *)&(timeout_ms), sizeof(timeout_ms))); \
    (failed) = (u8)(res != SOCKET_ERROR); \
} while (0)

static inline u8 sock_create_fail(sock_type_t sock_fd) { return (sock_fd == INVALID_SOCKET); }
static inline u8 sock_recv_fail(i64 recvd) { return (recvd == SOCKET_ERROR); }
static inline u8 sock_conn_fail(i32 retcode) { return (retcode == SOCKET_ERROR); }

static inline void sock_close(sock_type_t sock_fd) { closesocket(sock_fd); }
static inline void destroy_sock_frame(void) { WSACleanup(); }

static inline i64 sock_recv(socksock_type_t sock_fd, void *buf, u64 len, i32 flags) { // clang-format off
    return (i64)recv(sock_fd, (char *)buf, (i32)len, flags);
} // clang-format on

static inline i64 sock_recvfrom(sock_type_t sock, void *restrict buf, u64 cap, i32 flags, saddr *restrict from, socklen_t *fromlen) {
    i32 win_fromlen = (fromlen != NULL) ? (i32)(*fromlen) : 0;

    i32 result = recvfrom(sock, (char *)buf, (i32)cap, flags, from, fromlen);
    if (result != SOCKET_ERROR && fromlen != NULL) { *fromlen = (socklen_t)win_fromlen; }
    return (i64)result;
}

static inline i32 init_sock_frame(void) {
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        LOG_ERROR("%s", "Failed to setup socket frame! But I don't care, fuck you");
        return -1;
    }

    static inline int init_sock(void) {
        WSADATA wsaData;
        if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) { return -1; }
        return 0;
    }

#endif
