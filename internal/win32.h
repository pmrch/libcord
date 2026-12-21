#ifndef CDISCORD_WIN32_H
#define CDISCORD_WIN32_H

#ifndef _WIN32
#else

#include "log.h"
#include "types.h"

#define ALIGN(n) __declspec(align(n))

#define GET_ERROR_CODE (WSAGetLastError())
#define THREAD_LOCAL __declspec(thread)

#define WIN32_LEAN_AND_MEAN
#include "types.h"

#include <Windows.h>
#include <intrin.h>
#include <stdio.h>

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

static inline const char *get_error_string(int errnum) {
    static char buf[BITS64 * 2];
    (void)strerror_s(buf, sizeof(buf), errnum);
    return buf;
}

static inline u8 sockopt_timeout_recv(sock_type_t sock_fd, u64 secs) {
    DWORD timeout_ms = (DWORD)(secs * 1000);

    i64 res = (i64)setsockopt(sock_fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));
    return (res != SOCKET_ERROR);
}

static inline u8 sock_create_fail(sock_type_t sock_fd) { return (sock_fd == INVALID_SOCKET); }
static inline u8 sock_recv_fail(i64 recvd) { return (recvd == SOCKET_ERROR); }
static inline u8 sock_conn_fail(i32 retcode) { return (retcode == SOCKET_ERROR); }

static inline void sock_close(sock_type_t sock_fd) { closesocket(sock_fd); }
static inline void destroy_sock_frame(void) { WSACleanup(); }

static inline i64 sock_recv(sock_type_t sock_fd, void *buf, u64 len, i32 flags) { // clang-format off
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

    return 0;
}

static inline int init_sock(void) {
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) { return -1; }
    return 0;
}

static inline void secure_wipe(void *ptr, size_t len) { SecureZeroMemory(ptr, len); }
static inline void flockfile(FILE *file) { _lock_file(file); }
static inline void funlockfile(FILE *file) { _unlock_file(file); }

#endif
#endif
