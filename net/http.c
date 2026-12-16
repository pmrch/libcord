#include "http.h"
#include "constants.h"
#include "hkdf.h"
#include "log.h"
#include "platform.h"
#include "tls.h"

#define HTTPS_PORT 443
#define IV_SIZE 12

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

/*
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
}*/

// NOLINTNEXTLINE(readability-function-cognitive-complexity)
void connect_to_server(const char *hostname) {
    TlsConnection conn = {0};
    if (tls_connect(&conn, hostname, HTTPS_PORT) != TLS_OK) { return; }

    conn.cipher_suite = TLS_CHACHA20_POLY1305_SHA256;
    conn.state        = TLS_STATE_INITIAL;
    conn.version      = TLS1_2;

    TlsResult handshake_result = tls_handshake(&conn);
    if (handshake_result != TLS_OK) {
        LOG_ERROR("%s", "Failed to perform handshake!");
        sock_close(conn.socket);
        return;
    }

    /*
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

    sock_close(sock_fd);*/
}
