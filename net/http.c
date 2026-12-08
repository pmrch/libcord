#include "http.h"
#include "chacha20.h"
#include "constants.h"
#include "crypt.h"
#include "hkdf.h"
#include "log.h"
#include "platform.h"
#include "resolve.h"
#include "sha256.h"
#include "tls.h"
#include "utils.h"

#include <stdlib.h>
#include <string.h>

#define HTTPS_PORT 443
#define CIPHER_KEY 0x13
#define IV_SIZE 12

#define HKDF_EXTRACT(salt, out, ikm) \
    hkdf_extract((salt), (salt) == NULL ? 0 : sizeof((salt)), (out), sizeof((out)), (ikm), sizeof((ikm)))

#define HKDF_EXPAND_LABEL(secret, label, context, out) \
    hkdf_expand_label((secret), sizeof((secret)), (label), (context), (context) == NULL ? 0 : sizeof((context)), (out), sizeof((out)))

typedef struct {
    u8 shared[HASH_LEN];
    u8 early[HASH_LEN];
    u8 handshake[HASH_LEN];
    u8 client_hs[HASH_LEN];
    u8 server_hs[HASH_LEN];
} Secrets;

typedef struct {
    u8 server_key[HASH_LEN];
    u8 server_iv[IV_SIZE];
} HandshakeKeys;

static u16 get_cipher(const u8 *restrict buf, u16 offset_total) {
    for (u16 i = 0; i < offset_total; i++) {
        u8 val = buf[i];
        if (val == CIPHER_KEY) {
            LOG_DEBUG("Got it: 0x%02x", val);
            if (i < (offset_total - 1) && (buf[i + 1] >= 0x01 && buf[i + 1] <= 0x03)) {
                u16 cipher = (u16)(((u16)val << ONE_BYTE) | (u16)buf[i + 1]);
                LOG_DEBUG("Match found: 0x%04x", cipher);
                return cipher;
            }
        }
    }

    return 0;
}

static saddr_in create_sockaddr(const char *const HOSTNAME) {
    u32 addresses[DECODED_ANSWERS] = {0};
    u8  num_decoded;

    LOG_DEBUG("Got hostname: %s", HOSTNAME);
    get_addr_ipv4(HOSTNAME, addresses, &num_decoded);
    u32 main_addr = addresses[0];

    saddr_in addr = {.sin_addr.s_addr = htonl(main_addr), .sin_port = htons(HTTPS_PORT), .sin_family = AF_INET};
    return addr;
}

static i8 tcp_connect(sock_type_t sock_fd, saddr_in addr, socklen_t len) {
    if (SOCK_CONN_FAIL(connect(sock_fd, (saddr *)&addr, len))) {
        char ipv[BITS16] = {0};
        get_formatted_ipv4(ntohl(addr.sin_addr.s_addr), (u8 *)ipv);

        LOG_ERROR("Failed to connect to server: %s, error code: %d, fd: %li. Closing socket", ipv, GET_ERROR_CODE, (long)sock_fd);
        sock_close(sock_fd);
        return -1;
    }

    return 0;
}

static inline u8 is_tls_version(const u8 *restrict buf) {
    u16 val = (u16)((u16)buf[0] << ONE_BYTE | buf[1]);
    if (val == TLS1_0 || val == TLS1_2 || val == TLS1_3) { return 1; }
    return 0;
}

static i8 decode_server_pubkey(const u8 *restrict buf, u16 resp_len, u8 *restrict pubkey_out) {
    if (buf == NULL || pubkey_out == NULL) {
        LOG_ERROR("%s", "Cannot decode server pubkey, in or output buffer was NULL");
        return -1;
    }

    if (buf[0] == TYPE_HANDSHAKE) { buf += FIVE; } // Skip the header
    if (is_tls_version(buf)) { buf += 2; }         // Skip TLS version

    u8 first = 0;
    u8 other = 0;

    u16 offset = 0;
    for (u16 i = 0; i < resp_len; i++, offset++) {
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

static u16 get_application_data_len(sock_type_t sock_fd, u8 *restrict received, u64 maxlen, i64 *restrict b_received) {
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
}

// NOLINTNEXTLINE (readability-function-cognitive-complexity)
void connect_to_server(const char *hostname, const u8 *client_hello, u16 client_hello_len, u8 *restrict my_private_key) {
    char hexbuf[BITS64 << 3] = {0};

    saddr_in  addr = create_sockaddr(hostname);
    socklen_t len  = sizeof(addr);

    // NOLINTNEXTLINE (android-cloexec-socket)
    sock_type_t sock_fd = socket(AF_INET, RSOCK_STREAM_TYPE, 0);
    if (SOCK_CREATE_FAIL(sock_fd)) {
        LOG_ERROR("Failed to open socket to %s | %d", hostname, GET_ERROR_CODE);
        return;
    }

    sha256_ctx sha256 = {0};
    if (tcp_connect(sock_fd, addr, len)) {
        sock_close(sock_fd);
        return;
    }

    // Update can safely be called on client_hello, as it already omits the 5-byte header
    sha256_init(&sha256);
    sha256_update(&sha256, client_hello, client_hello_len);
    u8 received[MAX_TLS_CIPHERTEXT_LEN] = {0};

    write_buf_to_file("ch.bin", client_hello, client_hello_len);
    tls_record_send(sock_fd, TYPE_HANDSHAKE, client_hello, client_hello_len);
    i64 bytes_received = tls_record_recv(sock_fd, received, sizeof(received));

    if (bytes_received < 0) {
        sock_close(sock_fd);
        return;
    }

    u8 shared_secret[BITS32] = {0};
    u8 server_pubkey[BITS32] = {0};

    EXECUTE_SCOPED {
        fe51 shared_secret_field = {0};

        decode_server_pubkey(received, (u16)bytes_received, server_pubkey);
        curve25519(my_private_key, server_pubkey, shared_secret_field);
        encode_u_coordinate(shared_secret, shared_secret_field);

        buf_to_hex_ns(my_private_key, FOUR_BYTE, hexbuf, sizeof(hexbuf));
        LOG_DEBUG("Client private key: %s", hexbuf);

        buf_to_hex_ns(server_pubkey, sizeof(server_pubkey), hexbuf, sizeof(hexbuf));
        LOG_DEBUG("Server pubkey: %s", hexbuf);
    }

    write_buf_to_file("sh.bin", received + FIVE, (u64)bytes_received - FIVE);
    buf_to_hex_ns(received, (u64)bytes_received, hexbuf, sizeof(hexbuf));
    LOG_DEBUG("ServerHello: %s", hexbuf);

    buf_to_hex_upper(shared_secret, sizeof(shared_secret), hexbuf, sizeof(hexbuf));
    LOG_DEBUG("Shared secret: %s", hexbuf);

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
        write_buf_to_file("rec.bin", received, (u64)bytes_received);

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

        size_t n = enc_len - TWO_BYTE;
        while (n > 0 && plain[n - 1] == 0) { n--; }
        printf("inner content type: %02x\n", plain[n - 1]);

        free(plain);
    }

    sock_close(sock_fd);
}
