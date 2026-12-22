#include <inttypes.h>
#include <string.h>

#include "constants.h"
#include "hkdf.h"
#include "tls.h"
#include "tls_utils.h"

#include "curve25519.h"
#include "log.h"
#include "types.h"
#include "utils.h"

#define CIPHER_KEY 0x13

#define HKDF_EXTRACT(salt, out, ikm) \
    hkdf_extract((salt), (salt) == NULL ? 0 : sizeof((salt)), (out), sizeof((out)), (ikm), sizeof((ikm)))

#define HKDF_EXPAND_LABEL(secret, label, context, out) \
    hkdf_expand_label((secret), sizeof((secret)), (label), (context), (context) == NULL ? 0 : sizeof((context)), (out), sizeof((out)))

static inline void consume(const u8 *restrict *restrict cursor, u64 *restrict remaining, u64 amount) {
    if (*remaining < amount) { return; }

    *cursor += amount;
    *remaining -= amount;
}

TlsResult decode_server_pubkey(const u8 *restrict buf, u64 resp_len, u8 *restrict pubkey_out) {
    u16 key_share_data_rem = 0;
    u8  next_skip_amount   = 0;

    if (resp_len < TLS_MIN_MESSAGE_LENGTH) {
        LOG_ERROR("Too short response: %" PRIu64 " bytes", resp_len);
        return TLS_ERR_TRUNCATED_RECORD;
    }

    if (buf == NULL || pubkey_out == NULL) {
        LOG_ERROR("%s", "Cannot decode server pubkey, input or output buffer was NULL");
        return TLS_ERR_INVALID_ARG;
    }

    // Skip the record header if not stripped before
    if (buf[0] == TLS_TYPE_HANDSHAKE && is_tls_version(buf + 1)) { consume(&buf, &resp_len, FIVE); }

    // Message header found
    if (buf[0] == 0x02) {
        consume(&buf, &resp_len, 4); // Skip message header
        consume(&buf, &resp_len, 2); // And also skip TLS version
    }

    // Skip Server random, only skip 32 bytes if there is enough
    if (resp_len >= TLS_RANDOM_LENGTH) { consume(&buf, &resp_len, TLS_RANDOM_LENGTH); }

    // Skip session ID if available
    switch (buf[0]) {
        case 0x00: consume(&buf, &resp_len, 1); break;
        default: consume(&buf, &resp_len, buf[0] + 1); break;
    }

    // Skip Cipher Suite
    consume(&buf, &resp_len, 2);

    // Skip compression
    switch (buf[0]) {
        case 0x01:
        case 0x02:
        case 0x03: next_skip_amount = buf[0]; break;
        case 0x00: next_skip_amount = 1; break;
        default: next_skip_amount = 0; break;
    }

    consume(&buf, &resp_len, next_skip_amount);
    consume(&buf, &resp_len, 2); // Skip extensions length

    while (((u16)buf[0] << ONE_BYTE | buf[1]) != TLS_EXT_KEY_SHARE) {
        buf++;
        resp_len--;
    }

    if (((u16)buf[0] << ONE_BYTE | buf[1]) == TLS_EXT_KEY_SHARE) {
        buf += SIX; // Skip extension type, total data, and algorithm
        key_share_data_rem = (u16)((u16)buf[0] << ONE_BYTE | buf[1]);

        if (key_share_data_rem != X25519_KEYSIYZE) {
            LOG_ERROR("INVALID KEY SIZE CALCULATED: %u", key_share_data_rem);
            return TLS_ERR_INVALID_KEY_SHARE;
        }

        buf += 2; // skip to the actual key
        memcpy(pubkey_out, buf, X25519_KEYSIYZE);
    }

    return TLS_OK;
}

void calculate_handshake_keys(TlsHandshakeContext *restrict ctx) {
    // From the RFC: empty_hash = SHA384("")
    u8 empty_hash[HASH_LEN] = {0};

    // Declare required buffers
    u8 client_hs[HASH_LEN];
    u8 server_hs[HASH_LEN];

    u8 derived[HASH_LEN];
    u8 hello_hash[HASH_LEN];
    u8 initial_zeros[HASH_LEN] = {0};

    sha256_ctx tmp;
    sha256_init(&tmp);
    sha256_final(&tmp, empty_hash);
    sha256_final_nondestruct(&ctx->transcript, hello_hash);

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
