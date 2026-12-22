#ifndef TYPES_H
#define TYPES_H

#include "constants.h"
#include <stdint.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t  u8;

typedef int64_t i64;
typedef int32_t i32;
typedef int16_t i16;
typedef int8_t  i8;

typedef u64 fe51[LIMBS];

typedef const u8 *ro_bytes;

typedef u8 *restrict rw_bytes_r;
typedef const u8 *restrict ro_bytes_r;
typedef const char *restrict const str_ref;

typedef struct sockaddr_in  saddr_in;
typedef struct sockaddr_in6 saddr_in6;
typedef struct sockaddr     saddr;

typedef struct {
    void *ptr;
    u64   size;
} Wipeable;

typedef struct {
    u64 low_bits;
    u64 high_bits;
} pseudo_u128;

typedef struct {
    u64 t0, t1, t2, t3, t4;
} LimbRepr;

#ifndef __SIZEOF_INT128__
typedef pseudo_u128 u128;
#else
typedef __uint128_t u128;
#endif

#ifdef _WIN32
#pragma comment(lib, "ws2_32.lib")
#include <WS2tcpip.h>
#include <WinSock2.h>

typedef SOCKET sock_type_t;

static const int RSOCK_UDP_TYPE = SOCK_DGRAM;
static const int RSOCK_TCP_TYPE = SOCK_STREAM;

#else
#include <sys/socket.h>

typedef int32_t sock_type_t;

static const int RSOCK_UDP_TYPE = (SOCK_DGRAM | SOCK_CLOEXEC);
static const int RSOCK_TCP_TYPE = (SOCK_STREAM | SOCK_CLOEXEC);

typedef struct StackFile {
    i32 fd;
    i32 flags;
    i32 lbf; /* -1 for block-buffered, '\n' for line-buffered */

    u8 *buf;
    u64 buf_size;
    u64 rpos, rend;
    u64 wpos, wbase;

    u64 (*read)(struct StackFile *file, u8 *buf, u64 len);
    u64 (*write)(struct StackFile *file, const u8 *buf, u64 len);
    long (*seek)(struct StackFile *file, long offset, i32 whence);
    i32 (*close)(struct StackFile *file);
} StackFile;

enum {
    S_F_PERM = 1 << 0,
    S_F_NORD = 1 << 1,
    S_F_NOWR = 1 << 2,
    S_F_APP  = 1 << 3, /* mirrors musl's F_APP */
    S_F_EOF  = 1 << 4,
    S_F_ERR  = 1 << 5,
    S_F_SVB  = 1 << 6,
    S_F_OWNS = 1 << 7, /* close fd on close() */
};

typedef enum {
    AES_128_GCM_SHA256,
    AES_256_GCM_SHA384,
    CHACHA20_POLY1305_SHA256,
} Algo;

#endif

#endif
