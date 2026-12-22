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
    TLS_STATE_ERROR
} TlsState;

typedef enum {
    TLS_HS_SEND_CLIENT_HELLO,
    TLS_HS_WAIT_SERVER_HELLO,
    TLS_HS_PROCESS_SERVER_HELLO,
    TLS_HS_PROCESS_ENCRYPTED_EXTENSIONS,
    TLS_HS_PROCESS_CERTIFICATE,
    TLS_HS_PROCESS_CERTIFICATE_VERIFY,
    TLS_HS_WAIT_CCS,
    TLS_HS_WAIT_CCS_RECORD,
    TLS_HS_WAIT_ENCRYPTED_EXTENSIONS,
    TLS_HS_WAIT_CERTIFICATE,
    TLS_HS_WAIT_CERTIFICATE_VERIFY,
    TLS_HS_WAIT_SERVER_FINISHED,
    TLS_HS_SEND_CLIENT_FINISHED,

    TLS_HS_COMPLETE,
    TLS_HS_FAILURE
} TlsHandshakeState;

typedef enum {
    TLS_OK = 0,
    TLS_WANT_READ,
    TLS_WANT_WRITE,
    TLS_ERR_INVALID_ARG,
    TLS_ERR_TRUNCATED_RECORD,
    TLS_ERR_UNEXPECTED_MESSAGE,
    TLS_ERR_INVALID_KEY_SHARE,
    TLS_ERR_INVALID_CERTIFICATE,
    TLS_ERR_INVALID_FINISHED,
    TLS_ERR_RANDOM_GEN,
    TLS_ERR_CRYPTO,
    TLS_ERR_ALLOC,
    TLS_ERR_TRANSPORT
} TlsResult;

typedef struct {
    u8  key[TLS_HANDSHAKE_KEYSIZE];
    u8  iv[TLS_HANDSHAKE_IV_SIZE];
    u64 sequence_number;
} TlsTrafficState;

typedef struct {
    u8 client_private_key[X25519_KEYSIYZE];
    u8 client_public_key[X25519_KEYSIYZE];
    u8 server_public_key[X25519_KEYSIYZE];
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
    TlsHandshakeState state;

    // Compare
    u8 expected_message;
    u8 complete;
} TlsHandshakeProgress;

typedef struct {
    u8  received[MAX_TLS_CIPHERTEXT_LEN];
    u64 bytes_received;
    u64 bytes_processed;
    u64 carry_offset;
} TlsHandshakeIO;

typedef struct {
    TlsHandshakeIO       io;
    TlsHandshakeCrypto   crypto;
    TlsKeyExchange       key_exchange;
    sha256_ctx           transcript;
    TlsHandshakeProgress progress;
} TlsHandshakeContext;

typedef struct {
    /* Handshake state */
    TlsHandshakeContext handshake;

    /* Server Hostname */
    char hostname[UINT8_MAX];

    /* Application traffic state */
    TlsTrafficState client_traffic;
    TlsTrafficState server_traffic;

    /* Socket and TLS details */
    TlsState    state;
    sock_type_t socket;
    uint8_t     connected;
    uint16_t    version;
    uint16_t    cipher_suite;

    u8 _alignment_pad[];
} TlsConnection;

TlsResult tls_connect(TlsConnection *restrict conn, const char *restrict hostname, u16 port);
TlsResult tls_handshake(TlsConnection *restrict conn);

static inline u8 is_cipher_suite(const u8 *restrict buf) {
    u16 val = (u16)((u16)buf[0] << ONE_BYTE | buf[1]);

    switch (val) {
        case TLS_AES_128_GCM_SHA256:
        case TLS_CHACHA20_POLY1305_SHA256:
        case TLS_AES_256_GCM_SHA384: return 1;
        default: return 0;
    }
}

static inline u8 is_tls_version(const u8 *restrict buf) {
    u16 val = (u16)((u16)buf[0] << ONE_BYTE | buf[1]); // clang-format off

    switch (val) {
        case TLS1_0: case TLS1_1: case TLS1_2: case TLS1_3: { return 1; }
        default: { return 0; }
    }
} // clang-format on

static inline const char *strcsuite(u16 cipher_suite) {
    switch (cipher_suite) {
        case TLS_CHACHA20_POLY1305_SHA256: return "ChaCha20-Poly1305-SHA256";
        case TLS_AES_256_GCM_SHA384: return "AES-256-GCM-SHA384";
        case TLS_AES_128_GCM_SHA256: return "AES-128-GCM-SHA256";
        default: return "Unknown";
    }
}

static inline Algo match_csuite(u16 cipher_suite) {
    switch (cipher_suite) {
        case TLS_CHACHA20_POLY1305_SHA256: return CHACHA20_POLY1305_SHA256;
        case TLS_AES_128_GCM_SHA256: return AES_128_GCM_SHA256;
        case TLS_AES_256_GCM_SHA384: return AES_256_GCM_SHA384;
        default: return CHACHA20_POLY1305_SHA256;
    }
}

#endif
