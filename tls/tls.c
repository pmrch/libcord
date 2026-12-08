#include "tls.h"
#include "log.h"
#include "platform.h"
#include "types.h"
#include "utils.h"
#include <string.h>

#define HEADER_LEN 0x05

u16 build_client_hello(u8 *restrict buffer, const char *hostname, u16 hname_len, const u8 *restrict pubkey) {
    u16 list_len_sname = hname_len + 3;
    u16 ext_len_sname  = hname_len + FIVE;

    u16 offset = 0;

    // Handshake Header
    buffer[offset++]  = HANDSHAKE_MSG_TYPE;
    u16 hs_len_offset = offset;
    offset += 3;

    // Client Version (TLS 1.2 for compatibility)
    u16_append(TLS1_2, buffer, &offset);

    // Client random 32 bytes
    generate_random_bytes(BITS32, buffer + offset);
    offset += BITS32;

    // Random fake session 33 bytes with len included
    // buffer[offset++] = FAKE_SESSION_LEN;
    // generate_random_bytes(BITS32, buffer + offset);
    // offset += BITS32;
    buffer[offset++] = 0x00;

    /// Cipher suites
    // 2 bytes of cipher data
    u16_append(0x0002, buffer, &offset);
    u16_append((TLS_CHACHA20_POLY1305_SHA256), buffer, &offset);

    // Compression methods: 1 bytes of compression methods which is assigned with 00 (null)
    u16_append(TLS_COMPRESSION_METHODS_NULL, buffer, &offset);

    // Extension Length
    u16 ext_len_offset = offset;
    offset += 2;

    /// Extensions
    u16_append((u16)0x0000, buffer, &offset);    // Value for server_name extension
    u16_append(ext_len_sname, buffer, &offset);  // 2 bytes of extension length
    u16_append(list_len_sname, buffer, &offset); // 2 bytes of list length

    buffer[offset++] = 0x00; // DNS list type
    u16_append(hname_len, buffer, &offset);

    memcpy(buffer + offset, hostname, hname_len); // Copy the hostname
    offset += hname_len;

    // Extension - EC Point Formats
    u16_append(TLS_EXT_EC_POINT_FORMATS, buffer, &offset);
    u16_append(0x0002, buffer, &offset);                       // 2 bytes of format types follow
    u16_append(TLS_COMPRESSION_METHODS_NULL, buffer, &offset); // 1 byte of format types follow, 00 ("uncompressed")

    // Extension - Supported Groups
    u16_append(TLS_EXT_SUPPORTED_GROUPS, buffer, &offset);
    u16_append(0x0004, buffer, &offset); // (4) bytes of "supported group" extension data follows
    u16_append(0x0002, buffer, &offset); // 0x0002 (2) bytes of list elements

    u16_append(TLS_EXT_CURVE_X25519, buffer, &offset); // Selected curve type

    // Extension - Session Ticket
    /*buffer[offset++] = (TLS_EXT_SESSION_TICKET >> ONE_BYTE) & MASK_BYTE;
    buffer[offset++] = TLS_EXT_SESSION_TICKET & MASK_BYTE;
    buffer[offset++] = 0x00; // 0 bytes of "Session Ticket" extension data follows
    buffer[offset++] = 0x00;

    // Extension - Encrypt-Then-MAC
    buffer[offset++] = (TLS_EXT_ENCRYPT_THEN_MAC >> ONE_BYTE) & MASK_BYTE;
    buffer[offset++] = TLS_EXT_ENCRYPT_THEN_MAC & MASK_BYTE;
    buffer[offset++] = 0x00; // 0 bytes of "Encrypt Then MAC" extension data follows
    buffer[offset++] = 0x00;

    // Extension - Extended Master Secret
    buffer[offset++] = (TLS_EXT_EXTENDED_MASTER_SECRET >> ONE_BYTE) & MASK_BYTE;
    buffer[offset++] = TLS_EXT_EXTENDED_MASTER_SECRET & MASK_BYTE;
    buffer[offset++] = 0x00; // 0 bytes of "Extended Master Secret" extension data follows
    buffer[offset++] = 0x00;*/

    // Extension - Signature Algorithms
    u16_append(TLS_EXT_SIGNATURE_ALGORITHMS, buffer, &offset);

    buffer[offset++] = 0x00; // 10 bytes follow
    buffer[offset++] = TEN;
    buffer[offset++] = 0x00; // 8 bytes list follows
    buffer[offset++] = EIGHT;

    // 0x0804 RSA-PSS-SHA256, 0x0403 ECDSA-SHA256, 0x0807 Ed25519, and 0x0805 RSA-PSS-SHA384
    u16_append(TLS_EXT_SIG_ECDSA_SHA256, buffer, &offset); // The list begins
    u16_append(TLS_EXT_SIG_RSA_PSS_SHA256, buffer, &offset);
    u16_append(TLS_EXT_SIG_RSA_PSS_SHA384, buffer, &offset);
    u16_append(TLS_EXT_SIG_ED25519, buffer, &offset); // list end

    // Extension - Supported Versions
    u16_append(TLS_EXT_SUPPORTED_VERSIONS, buffer, &offset);

    /*
    buffer[offset++] = 0x00; // 3 bytes follow: 1 for length , 2 for each version
    buffer[offset++] = 0x03;
    buffer[offset++] = 0x02; // 2 bytes for versions
    */

    buffer[offset++] = 0x00; // 5 bytes follow: 1 for length , 4 for each version
    buffer[offset++] = FIVE;
    buffer[offset++] = FOUR;

    u16_append(TLS1_2, buffer, &offset);
    u16_append(TLS1_3, buffer, &offset);

    // Extension - PSK Key Exchange Modes
    /*buffer[offset++] = (TLS_EXT_PSK_KEY_EXCHANGE_MODES >> ONE_BYTE) & MASK_BYTE;
    buffer[offset++] = TLS_EXT_PSK_KEY_EXCHANGE_MODES & MASK_BYTE;

    buffer[offset++] = 0x00; // 2 Bytes of data flow in
    buffer[offset++] = 0x02;
    buffer[offset++] = 0x01; // 1 byte of PSK Exchange Modes
    buffer[offset++] = 0x01; // assigned value for "PSK with (EC)DHE key establishment"*/

    // Extension - Key Share
    u16_append(TLS_EXT_KEY_SHARE, buffer, &offset);
    u16_append(TLS_KEY_SHARE_EXT_LEN, buffer, &offset);
    u16_append(TLS_KEY_SHARE_DATA_LEN, buffer, &offset);
    u16_append(TLS_KEY_SHARE_KEX_X25519, buffer, &offset);
    u16_append(TLS_KEY_SHARE_PUBKEY_LEN, buffer, &offset);

    memcpy(buffer + offset, pubkey, BITS32);
    offset += BITS32;
    /// Extensions end

    LOG_DEBUG("ext_len_offset: %u | hs_len_offset: %u | offset: %u", ext_len_offset, hs_len_offset, offset);

    // Backfill extension length
    u16 ext_len = (u16)(offset - ext_len_offset - 2);
    u16_append(ext_len, buffer, &ext_len_offset);

    // Backfill Handshake Length
    u16 hs_len = offset - 4;

    buffer[hs_len_offset++] = (hs_len >> (ONE_BYTE * 2)) & MASK_BYTE;
    u16_append(hs_len, buffer, &hs_len_offset);

    return offset;
}

static i64 get_header(sock_type_t sock_fd, u8 *restrict buf) {
    u64 remaining = FIVE;
    i64 received  = 0;
    u8  retries   = 0;

    // Header is 5 bytes
    while (received != FIVE) {
        i64 inner_recv = SOCK_RECV(sock_fd, buf, remaining, 0);

        if (inner_recv == 0) {
            LOG_ERROR("%s", "TCP stream EOF detected");
            return 0;
        }

        if (retries >= 4) {
            LOG_ERROR("%s", "Header receive failed too many times, cancel!");
            return -1;
        }

        if (SOCK_RECV_FAIL(inner_recv)) {
            LOG_ERROR("Failed to receive next %lu bytes from socket, status: %li", remaining, inner_recv);
            retries++;
            continue;
        }

        LOG_VERBOSE("For header, received %li bytes", inner_recv);

        retries = 0;
        remaining -= (u64)inner_recv;
        received += inner_recv;
    }

    return received;
}

static i64 receive_exact(sock_type_t sock_fd, u8 *restrict buf, u64 bytes_to_read) {
    u8 recv_buffer[1 << TEN] = {0};

    i64 received_total = 0;
    i64 current_recvd  = 0;
    u8  recv_retries   = 0;

    u64 remaining_bytes = bytes_to_read;
    while ((u64)received_total != bytes_to_read) {
        u8 fits = sizeof(recv_buffer) >= remaining_bytes;
        // current_recvd = SOCK_RECV(sock_fd, buf, (sizeof(recv_buffer) >= remaining_bytes) ? remaining_bytes :
        // sizeof(recv_buffer), 0);
        if (sizeof(recv_buffer) >= remaining_bytes) {
            current_recvd = SOCK_RECV(sock_fd, recv_buffer, remaining_bytes, 0);
        } else {
            current_recvd = SOCK_RECV(sock_fd, recv_buffer, sizeof(recv_buffer), 0);
        }

        if (recv_retries >= 4) {
            LOG_ERROR("%s", "Header receive failed too many times, cancel!");
            return -1;
        }

        if (SOCK_RECV_FAIL(current_recvd)) {
            LOG_ERROR("Failed to receive next %lu bytes from socket, status: %li", remaining_bytes, current_recvd);
            recv_retries++;
            continue;
        }

        if (current_recvd == 0) {
            LOG_ERROR("%s", "EOF DETECTED FOR TCP STREAM");
            return received_total;
        }

        memcpy(buf + received_total, recv_buffer, (u64)current_recvd);
        remaining_bytes -= (u64)current_recvd;
        received_total += current_recvd;

        LOG_DEBUG("Received total currently: %li bytes", received_total);
        recv_retries = 0;
    }

    return received_total;
}

i64 tls_record_recv(sock_type_t sock_fd, u8 *restrict buf, u64 bufsize) {
    if (buf == NULL) {
        LOG_ERROR("%s", "Passed TLS record output buffer was NULL");
        return -1;
    }

    if (bufsize < FIVE) {
        LOG_ERROR("%lu bytes of buffer capacity is in sufficient to even get the header", bufsize);
        return -1;
    }

    u8  shit           = 0;
    i64 total_received = 0;

    EXECUTE_SCOPED {
        i64 got_header = get_header(sock_fd, buf);

        if (got_header < 0) { return -1; }
        if (got_header == 0) { shit = 1; }

        LOG_DEBUG("Answer header: %02x %02x %02x %02x %02x", buf[0], buf[1], buf[2], buf[3], buf[4]);
        total_received += got_header;
    }

    u32 bytes_to_receive = (u32)(buf[3] << ONE_BYTE | buf[4]);
    LOG_DEBUG("Expected to receive %u bytes of TLS record after header", bytes_to_receive);
    u64 receive_ceiling = bufsize - FIVE;

    u8 *buf_ptr = buf;
    if (!shit) { buf_ptr += FIVE; }

    i64 current_recvd = -1;
    if (receive_ceiling < bytes_to_receive) { // clang-format off
        LOG_WARN("%u bytes is greater than buffer, capacity: %lu. Will only receive first %lu bytes", bytes_to_receive, bufsize, bufsize);
        current_recvd = receive_exact(sock_fd, buf_ptr, receive_ceiling); // clang-format on

        if (current_recvd < 0) {
            LOG_ERROR("Failed to receive %lu bytes of record", receive_ceiling);
            return -1;
        }

        total_received += current_recvd;
        return total_received;
    }

    total_received += receive_exact(sock_fd, buf_ptr, bytes_to_receive);
    return total_received;
}

i64 tls_record_send(sock_type_t sock_fd, const u8 TYPE, const u8 *payload, u16 len) {
    TlsHeader header;
    header.type  = TYPE;
    header.proto = htons(TLS1_2);
    header.size  = htons(len);

    socklen_t sent       = 0;
    packet_t  header_ptr = (packet_t)&header;
    LOG_VERBOSE("TLS ClientHello header: type=0x%02x, proto=0x%04x, len=0x%04x", header.type, ntohs(header.proto), ntohs(header.size));

    while (sent < HEADER_LEN) {
        i64 sss = send(sock_fd, header_ptr + sent, HEADER_LEN - sent, 0);
        if (sss < 0 && errno == EINTR) { continue; }
        if (sss < 0) { return -1; }
        sent += (socklen_t)sss;
    }

    LOG_DEBUG("Successfully sent %u bytes header", sent);
    packet_t ptr = (packet_t)payload;

    sent = 0;
    while (sent < len) {
        i64 sss = send(sock_fd, ptr + sent, len - sent, 0);
        if (sss < 0 && errno == EINTR) { continue; }
        if (sss < 0) { return -1; }
        sent += (socklen_t)sss;
    }

    return (i64)sent;
}
