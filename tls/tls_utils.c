#include "tls_utils.h"
#include "hkdf.h"
#include "tls.h"

#include "crypt.h"
#include "log.h"
#include "types.h"
#include "utils.h"

#define CIPHER_KEY 0x13

#define HKDF_EXTRACT(salt, out, ikm) \
    hkdf_extract((salt), (salt) == NULL ? 0 : sizeof((salt)), (out), sizeof((out)), (ikm), sizeof((ikm)))

#define HKDF_EXPAND_LABEL(secret, label, context, out) \
    hkdf_expand_label((secret), sizeof((secret)), (label), (context), (context) == NULL ? 0 : sizeof((context)), (out), sizeof((out)))

i8 decode_server_pubkey(const u8 *restrict buf, u64 resp_len, u8 *restrict pubkey_out) {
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

void calculate_handshake_keys(TlsHandshakeContext *restrict ctx) {
    // From the RFC: empty_hash = SHA384("")
    u8 empty_hash[HASH_LEN];

    // Declare required buffers
    u8 client_hs[HASH_LEN];
    u8 server_hs[HASH_LEN];

    u8 derived[HASH_LEN];
    u8 hello_hash[HASH_LEN];
    u8 initial_zeros[HASH_LEN] = {0};

    sha256_ctx tmp;
    sha256_init(&tmp);
    sha256_final(&tmp, empty_hash);
    sha256_final(&ctx->transcript, hello_hash);

    // early_secret = HKDF-Extract(salt: 00, key: 00...)
    HKDF_EXTRACT(NULL, ctx->crypto.early_secret, initial_zeros);

    // derived_secret = HKDF-Expand-Label(key: early_secret, label: "derived", ctx: empty_hash, len: 48)
    HKDF_EXPAND_LABEL(ctx->crypto.early_secret, "derived", empty_hash, derived);

    // handshake_secret = HKDF-Extract(salt: derived_secret, key: shared_secret)
    HKDF_EXTRACT(derived, ctx->crypto.handshake_secret, ctx->key_exchange.shared_secret);

    // client_secret = HKDF-Expand-Label(key: handshake_secret, label: "c hs traffic", ctx: hello_hash, len: 48)
    HKDF_EXPAND_LABEL(ctx->crypto.handshake_secret, "c hs traffic", hello_hash, client_hs);

    // server_secret = HKDF-Expand-Label(key: handshake_secret, label: "s hs traffic", ctx: hello_hash, len: 48)
    HKDF_EXPAND_LABEL(ctx->crypto.handshake_secret, "s hs traffic", hello_hash, server_hs);

    // server_handshake_key = HKDF-Expand-Label(key: server_secret, label: "key", ctx: "", len: 32)
    HKDF_EXPAND_LABEL(server_hs, "key", NULL, ctx->crypto.server.key);

    // server_handshake_iv = HKDF-Expand-Label(key: server_secret, label: "iv", ctx: "", len: 12)
    HKDF_EXPAND_LABEL(server_hs, "iv", NULL, ctx->crypto.server.iv);
}

// This function populates the ephemeral keypair
TlsResult generate_client_keypair(TlsKeyExchange *restrict kex) {
    u8 basepoint[X25519_KEYSIYZE] = {NINE};

    fe51 output_field_element = {0};
    if (generate_random_bytes(X25519_KEYSIYZE, kex->client_private_key)) { return TLS_ERR_RANDOM_GEN; }

    curve25519(kex->client_private_key, basepoint, output_field_element);
    encode_u_coordinate(kex->client_public_key, output_field_element);

    return TLS_OK;
}

void derive_server_shared_secret(TlsKeyExchange *restrict kex, TlsHandshakeIO *restrict in_out) {
    fe51 shared_secret_field = {0};

    decode_server_pubkey(in_out->received + FIVE, in_out->bytes_received - FIVE, kex->server_public_key);
    curve25519(kex->client_private_key, kex->server_public_key, shared_secret_field);
    encode_u_coordinate(kex->shared_secret, shared_secret_field);
}

u16 get_cipher(const u8 *restrict buf, u64 buflen) {
    for (u64 i = 0; i < buflen; i++) {
        u8 val = buf[i];
        if (val == CIPHER_KEY) {
            // LOG_DEBUG("Got it: 0x%02x", val);
            if (i < (buflen - 1) && (buf[i + 1] >= 0x01 && buf[i + 1] <= 0x03)) {
                u16 cipher = (u16)(((u16)val << ONE_BYTE) | (u16)buf[i + 1]);
                // LOG_DEBUG("Match found: 0x%04x", cipher);
                return cipher;
            }
        }
    }

    return 0;
}

/*u16 get_application_data_len(sock_type_t sock_fd, u8 *restrict received, u64 maxlen, i64 *restrict b_received) {
    u8  found_data     = 0;
    i64 bytes_received = 0;

    do {
        bytes_received = tls_record_recv(sock_fd, received, maxlen);

        if (bytes_received <= 0) {
            LOG_WARN("%s", "Failed to receive record, trying next");
            continue;
        }

        LOG_DEBUG("Got record of type: 0x%02x", received[0]);
        if (received[0] == APPLICATION_DATA) { found_data = 1; }
    } while (!found_data);

    *b_received = bytes_received;
    return (u16)(received[3] << ONE_BYTE | received[4]);
}*/
