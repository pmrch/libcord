#include "constants.h"
#include "hkdf.h"
#include "log.h"
#include "sha256.h"
#include "tls.h"
#include "tls_utils.h"
#include "types.h"
#include "utils.h"

#define HELLO_SIZE 512

#define HKDF_EXTRACT(salt, out, ikm) \
    hkdf_extract((salt), (salt) == NULL ? 0 : sizeof((salt)), (out), sizeof((out)), (ikm), sizeof((ikm)))

#define HKDF_EXPAND_LABEL(secret, label, context, out) \
    hkdf_expand_label((secret), sizeof((secret)), (label), (context), (context) == NULL ? 0 : sizeof((context)), (out), sizeof((out)))

static TlsResult tls_send_client_hello(TlsConnection *restrict conn) {
    // clang-format off
    TlsKeyExchange *kex = &conn->handshake.key_exchange;
    TlsResult send_res = generate_client_keypair(kex);
    if (send_res != TLS_OK) {
        LOG_ERROR("%s", "Failed to send ClientHello!");
        return send_res;
    }

    // clang-format on
    u8  hellobuf[HELLO_SIZE] = {0};
    u64 hostname_length      = strlen(conn->hostname);
    u16 client_hello_len     = build_client_hello(hellobuf, conn->hostname, (u16)hostname_length, kex->client_public_key);

    if (tls_record_send(conn->socket, TYPE_HANDSHAKE, hellobuf, client_hello_len) < 0) {
        LOG_ERROR("Failed to send client hello to server %s", conn->hostname);
        return TLS_ERR_TRANSPORT;
    }

    sha256_init(&conn->handshake.transcript);
    sha256_update(&conn->handshake.transcript, hellobuf, client_hello_len);

    conn->handshake.progress.state = TLS_HS_WAIT_SERVER_HELLO;
    return TLS_OK;
}

static TlsResult tls_recv_server_hello(sock_type_t sock_fd, TlsHandshakeContext *restrict ctx) {
    i64 bytes_received = tls_record_recv(sock_fd, ctx->io.received, sizeof(ctx->io.received));
    if (bytes_received < 0) { return TLS_ERR_TRANSPORT; }

    ctx->progress.state    = TLS_HS_PROCESS_SERVER_HELLO;
    ctx->io.bytes_received = (u64)bytes_received;
    return TLS_OK;
}

static TlsResult tls_process_server_hello(TlsHandshakeContext *restrict ctx) {
    u8  empty_hash[HASH_LEN];
    u16 server_cipher_suite;

    derive_server_shared_secret(&ctx->key_exchange, &ctx->io);
    LOG_INFO("Processing hash for ServerHello, writing %lu bytes", ctx->io.bytes_received - FIVE);
    sha256_update(&ctx->transcript, ctx->io.received + FIVE, ctx->io.bytes_received - FIVE);

    server_cipher_suite = get_cipher(ctx->io.received, ctx->io.bytes_received);
    LOG_DEBUG("Received cipher suite 0x%04x", server_cipher_suite);

    sha256_ctx tmp = {0};
    sha256_init(&tmp);
    sha256_final(&tmp, empty_hash);

    calculate_handshake_keys(ctx);
    ctx->progress.state = TLS_HS_COMPLETE;

    return TLS_OK;
}

/*
        // This is where we read past the ServerHello
        u16 enc_len = get_application_data_len(sock_fd, received, sizeof(received), &bytes_received);
        LOG_DEBUG("%u bytes of wrapped data follows", enc_len);

        // received[bytes_received - 1]
        u8 aead_tag[TWO_BYTE] = {0};
        memcpy(aead_tag, received + ((u64)bytes_received - 1 - sizeof(aead_tag)), sizeof(aead_tag));
        u8 *plain = (u8 *)malloc(enc_len - TWO_BYTE);

        ChaCha20State c_state = {0};
        chacha20_init(&c_state, hskeys.server_key, 1, hskeys.server_iv);
        chacha20_encrypt(&c_state, (char *)received + FIVE, enc_len - TWO_BYTE, plain);

        // clang-format off
        LOG_DEBUG("First bytes: %02x %02x %02x %02x %02x %02x %02x %02x",
            plain[0], plain[1], plain[2], plain[3], plain[4], plain[5], plain[6], plain[7]); // clang-format on

        free(plain);
    }
*/

static TlsResult tls_handshake_step(TlsConnection *restrict conn) {
    switch (conn->handshake.progress.state) {
        case TLS_HS_SEND_CLIENT_HELLO: return tls_send_client_hello(conn);
        case TLS_HS_WAIT_SERVER_HELLO: return tls_recv_server_hello(conn->socket, &conn->handshake);
        case TLS_HS_PROCESS_SERVER_HELLO: return tls_process_server_hello(&conn->handshake);
        case TLS_HS_WAIT_ENCRYPTED_EXTENSIONS: return 1;
        case TLS_HS_COMPLETE: return 0;
        case TLS_HS_FAILURE: return -1;
        default: LOG_ERROR("%s", "Not Implemented Yet"); return 0;
    }
}

TlsResult tls_handshake(TlsConnection *restrict conn) {
    TlsResult result;

    while (conn->handshake.progress.state != TLS_HS_COMPLETE) {
        result = tls_handshake_step(conn);
        if (result != TLS_OK) { return result; }
    }

    return TLS_OK;
}
