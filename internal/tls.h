#ifndef CDISCORD_TLS_H
#define CDISCORD_TLS_H

#include "constants.h"
#include "sha256.h"
#include "types.h"

u16 build_client_hello(u8 *restrict buffer, const char *hostname, u16 hname_len, const u8 *restrict pubkey);

i64 tls_record_recv(sock_type_t sock_fd, u8 *restrict buf, u64 bufsize);
i64 tls_record_send(sock_type_t sock_fd, u8 type, const u8 *payload, u16 len);

#pragma pack(push, 1)
typedef struct {
    u8  type;
    u16 proto;
    u16 size;
} TlsHeader;
#pragma pack(pop)

typedef enum {
    TLS_STATE_INITIAL,
    TLS_STATE_HANDSHAKE,
    TLS_STATE_ESTABLISHING,
    TLS_STATE_CLOSING,
    TLS_STATE_CLOSED,
    TLS_STATE_ERROR,
} TlsState;

typedef struct {
    u8  key[TLS_HANDSHAKE_KEYSIZE];
    u8  iv[TLS_HANDSHAKE_IV_SIZE];
    u64 sequence_number;
} TlsTrafficState;

typedef struct {
    u8 private_key[X25519_KEYSIYZE];
    u8 public_key[X25519_KEYSIYZE];
    u8 peer_public_key[X25519_KEYSIYZE];
    u8 shared_secret[X25519_KEYSIYZE];
} TlsKeyExchange;

typedef struct {
    u8 early_secret[TLS_HANDSHAKE_KEYSIZE];
    u8 handshake_secret[TLS_HANDSHAKE_KEYSIZE];

    u8 client_handshake_secret[TLS_HANDSHAKE_KEYSIZE];
    u8 server_handshake_secret[TLS_HANDSHAKE_KEYSIZE];

    TlsTrafficState client;
    TlsTrafficState server;
} TlsHandshakeCrypto;

typedef struct {
    u8 state;
    u8 expected_message;
    u8 complete;
} TlsHandshakeProgress;

typedef struct {
    TlsHandshakeCrypto   crypto;
    TlsKeyExchange       key_exchange;
    sha256_ctx           transcript;
    TlsHandshakeProgress progress;
} TlsHandshakeContext;

typedef struct {
    sock_type_t socket;
    TlsState    state;
    uint16_t    version;
    uint16_t    cipher_suite;

    /* Handshake state */
    TlsHandshakeContext handshake;

    /* Application traffic state */
    TlsTrafficState client_traffic;
    TlsTrafficState server_traffic;
} TlsConnection;
#endif

i32 tls_connect(TlsConnection *restrict conn, const char *restrict hostname);
