#include "constants.h"
#include "crypt.h"
#include "log.h"
#include "platform.h"
#include "sha256.h"
#include "tls.h"
#include "types.h"
#include "utils.h"

#define HELLO_SIZE 512

static i8 decode_server_pubkey(const u8 *restrict buf, u64 resp_len, u8 *restrict pubkey_out) {
    if (buf == NULL || pubkey_out == NULL) {
        LOG_ERROR("%s", "Cannot decode server pubkey, in or output buffer was NULL");
        return -1;
    }

    if (buf[0] == TYPE_HANDSHAKE) { buf += FIVE; } // Skip the header
    if (is_tls_version(buf)) { buf += 2; }         // Skip TLS version

    u8 first = 0;
    u8 other = 0;

    u16 offset = 0;
    for (u64 i = 0; i < resp_len; i++, offset++) {
        other = buf[i];
        if (i != 0x00 && other == TLS_EXT_KEY_SHARE && buf[i - 1] == 0x00) { first = buf[i - 1]; }

        if (((first << ONE_BYTE) | other) == TLS_EXT_KEY_SHARE) {
            offset--;
            break;
        }
    }

    offset += EIGHT; // Skip the extension type, length, name, kex len
    for (u8 i = 0; i < (1 << FIVE); i++) { pubkey_out[i] = buf[offset + i]; }
    return 0;
}

// This function populates the ephemeral keypair
static TlsResult generate_client_keypair(TlsKeyExchange *restrict kex) {
    u8 basepoint[X25519_KEYSIYZE] = {NINE};

    fe51 output_field_element = {0};
    if (generate_random_bytes(X25519_KEYSIYZE, kex->client_private_key)) { return TLS_ERR_RANDOM_GEN; }

    curve25519(kex->client_private_key, basepoint, output_field_element);
    encode_u_coordinate(kex->client_public_key, output_field_element);

    return TLS_OK;
}

static void derive_server_shared_secret(TlsKeyExchange *restrict kex, TlsHandshakeIO *restrict in_out) {
    fe51 shared_secret_field = {0};

    decode_server_pubkey(in_out->received + FIVE, in_out->bytes_received - FIVE, kex->server_public_key);
    curve25519(kex->client_private_key, kex->server_public_key, shared_secret_field);
    encode_u_coordinate(kex->shared_secret, shared_secret_field);
}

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

    ctx->progress.state = TLS_HS_PROCESS_SERVER_HELLO;
    return TLS_OK;
}

static TlsResult tls_process_server_hello(TlsHandshakeContext *restrict ctx) {
    u8  hello_hash[SHA256_DIGEST_SIZE];
    u16 server_cipher_suite;

    derive_server_shared_secret(&ctx->key_exchange, &ctx->io);
    sha256_update(&ctx->transcript, ctx->io.received + FIVE, ctx->io.bytes_received - FIVE);
    sha256_final(&ctx->transcript, hello_hash);

    // server_cipher_suite = get_cipher(ctx->io.received, ctx->io.bytes_received);
}

/*
u8  hello_hash[BITS32];
    u16 cipher = get_cipher(received + FIVE, (u16)bytes_received - FIVE);

    Secrets       secrets = {0};
    HandshakeKeys hskeys  = {0};

    if (cipher == TLS_CHACHA20_POLY1305_SHA256) {
        LOG_INFO("Received requested cipher: 0x%04x", (u16)TLS_CHACHA20_POLY1305_SHA256);

        // Concatenating ServerHello to ClientHello, here we have to explicitly omit the 5-byte header
        sha256_update(&sha256, received + FIVE, (u64)bytes_received - FIVE);
        sha256_final(&sha256, hello_hash);

        buf_to_hex_ns(hello_hash, sizeof(hello_hash), hexbuf, (u64)bytes_received);
        LOG_INFO("Hello hash was created: %s", hexbuf);

        EXECUTE_SCOPED {
            // From the RFC: empty_hash = SHA384("")
            u8 empty_hash[HASH_LEN];

            sha256_ctx tmp;
            sha256_init(&tmp);
            sha256_final(&tmp, empty_hash);

            // early_secret = HKDF-Extract(salt: 00, key: 00...)
            u8 initial_zeros[HASH_LEN] = {0};
            HKDF_EXTRACT(NULL, secrets.early, initial_zeros);

            // derived_secret = HKDF-Expand-Label(key: early_secret, label: "derived", ctx: empty_hash, len: 48)
            u8 derived[HASH_LEN];
            HKDF_EXPAND_LABEL(secrets.early, "derived", empty_hash, derived);

            // handshake_secret = HKDF-Extract(salt: derived_secret, key: shared_secret)
            HKDF_EXTRACT(derived, secrets.handshake, shared_secret);
        }

        HKDF_EXPAND_LABEL(secrets.handshake, "c hs traffic", hello_hash, secrets.client_hs);
        HKDF_EXPAND_LABEL(secrets.handshake, "s hs traffic", hello_hash, secrets.server_hs);

        HKDF_EXPAND_LABEL(secrets.server_hs, "key", NULL, hskeys.server_key);
        HKDF_EXPAND_LABEL(secrets.server_hs, "iv", NULL, hskeys.server_iv);

        buf_to_hex_ns(secrets.server_hs, sizeof(secrets.server_hs), hexbuf, sizeof(hexbuf));
        LOG_INFO("Server handshake hash was created: %s", hexbuf);

        buf_to_hex_ns(hskeys.server_iv, sizeof(hskeys.server_iv), hexbuf, sizeof(hexbuf));
        LOG_INFO("Server IV: %s", hexbuf);

        buf_to_hex_ns(hskeys.server_key, sizeof(hskeys.server_key), hexbuf, sizeof(hexbuf));
        LOG_INFO("Server Key: %s", hexbuf);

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
        case TLS_HS_PROCESS_SERVER_HELLO: return tls_process_server_hello(conn);
        case TLS_HS_WAIT_ENCRYPTED_EXTENSIONS: return 1;
        case TLS_HS_COMPLETE: return 0;
        case TLS_HS_FAILURE: return -1;
        default: LOG_ERROR("%s", "Not Implemented Yet"); return 0;
    }
}

i32 tls_handshake(TlsConnection *restrict conn) {
    TlsResult result;

    while (conn->handshake.progress.state != TLS_HS_COMPLETE) {
        result = tls_handshake_step(conn);
        if (result != TLS_OK) { return (i32)result; }
    }

    return (i32)TLS_OK;
}
