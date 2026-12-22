#include "aead.h"
#include "constants.h"
#include "log.h"
#include "platform.h"
#include "sha256.h"
#include "tls.h"
#include "tls_utils.h"
#include "types.h"
#include "utils.h"

#include <inttypes.h>
#include <string.h>

#define HELLO_SIZE 512
static THREAD_LOCAL char HEXBUF[BUF_MAX];

static TlsResult tls_send_client_hello(TlsConnection *restrict conn) {
    // clang-format off
    TlsKeyExchange *kex = &conn->handshake.key_exchange;
    TlsResult send_res = generate_client_keypair(kex);
    if (send_res != TLS_OK) {
        secure_wipe(kex, sizeof(*kex)); // In case partial results
        LOG_ERROR("%s", "Failed to send ClientHello! Ephemeral key generation failed");
        return send_res;
    }

    // clang-format on
    u8  hellobuf[HELLO_SIZE] = {0};
    u64 hostname_length      = strlen(conn->hostname);
    u16 client_hello_len     = build_client_hello(hellobuf, conn->hostname, (u16)hostname_length, kex->client_public_key);

    if (tls_record_send(conn->socket, TLS_TYPE_HANDSHAKE, hellobuf, client_hello_len) < 0) {
        secure_wipe(kex, sizeof(*kex));
        LOG_ERROR("Failed to send client hello to server %s", conn->hostname);
        return TLS_ERR_TRANSPORT;
    }

    sha256_init(&conn->handshake.transcript);
    sha256_update(&conn->handshake.transcript, hellobuf, client_hello_len);
    LOG_DEBUG("%s", "Computed Client Hello into handshake transcript");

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

static TlsResult tls_process_server_hello(TlsHandshakeContext *restrict ctx, u16 *restrict cipher_suite) {
    u16 server_cipher_suite;

    derive_server_shared_secret(&ctx->key_exchange, &ctx->io);
    LOG_INFO("Processing hash for ServerHello, writing %" PRIu64 " bytes", ctx->io.bytes_received - FIVE);
    sha256_update(&ctx->transcript, ctx->io.received + FIVE, ctx->io.bytes_received - FIVE);

    server_cipher_suite = get_cipher(ctx->io.received, ctx->io.bytes_received);
    LOG_DEBUG("Received cipher suite 0x%04x (%s)", server_cipher_suite, strcsuite(server_cipher_suite));
    *cipher_suite = server_cipher_suite;

    calculate_handshake_keys(ctx);
    ctx->progress.state = TLS_HS_WAIT_CCS;

    return TLS_OK;
}

static TlsResult tls_recv_ccs(TlsHandshakeContext *restrict ctx, sock_type_t sock_fd) {
    i64 bytes_received = tls_record_recv(sock_fd, ctx->io.received, sizeof(ctx->io.received));
    if (bytes_received < 0) { return TLS_ERR_TRANSPORT; }

    buf_to_hex(ctx->io.received, (u64)bytes_received, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Server CCS: %s", HEXBUF);

    ctx->progress.state    = TLS_HS_WAIT_CCS_RECORD;
    ctx->io.bytes_received = (u64)bytes_received;
    return TLS_OK;
}

static TlsResult tls_recv_ccs_record(TlsHandshakeContext *restrict ctx, sock_type_t sock_fd) {
    i64 bytes_received = tls_record_recv(sock_fd, ctx->io.received, sizeof(ctx->io.received));
    if (bytes_received < 0) { return TLS_ERR_TRANSPORT; }

    ctx->progress.state    = TLS_HS_WAIT_ENCRYPTED_EXTENSIONS;
    ctx->io.bytes_received = (u64)bytes_received;
    return TLS_OK;
}

static TlsResult tls_decrypt_all(TlsHandshakeContext *restrict ctx, u16 cipher_suite) {
    u8 *restrict ciphertext;
    const u8 *restrict tag;

    u8 nonce[NONCE_LEN];
    u8 aad[TLS_AAD_LENGTH];

    AEAD_State aead;
    SealIn     input;
    OpenOut    output;

    u64 encrypted_body_length = ctx->io.bytes_received - TLS_AAD_LENGTH;
    u64 ciphertext_length     = encrypted_body_length - TLS_AUTH_TAG_LENGTH;

    TlsTrafficState *restrict srv = &ctx->crypto.server;
    memset(nonce, 0, sizeof(nonce));
    derive_nonce(srv->iv, srv->sequence_number, nonce);

    buf_to_hex(nonce, sizeof(nonce), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_VERBOSE("Derived nonce: %s", HEXBUF);
    memcpy(aad, ctx->io.received, sizeof(aad));

    ciphertext = ctx->io.received + sizeof(aad);
    tag        = ctx->io.received + sizeof(aad) + ciphertext_length;

    LOG_DEBUG("Bytes received: %lu", ctx->io.bytes_received);
    LOG_DEBUG("Ciphertext length: %lu", ciphertext_length);
    LOG_DEBUG("Seq number: %lu", srv->sequence_number);

    buf_to_hex(tag, TLS_AUTH_TAG_LENGTH, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Tag: %s", HEXBUF);

    aead_init(&aead, srv->key, match_csuite(cipher_suite), srv->iv);
    input  = (SealIn){.aad = aad, .aad_len = sizeof(aad), .plaintext = ciphertext, .plaintext_len = ciphertext_length};
    output = (OpenOut){.ciphertext = ciphertext, .plaintext = ciphertext, .tag = tag};

    buf_to_hex(ciphertext, 1 << FIVE, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_VERBOSE("Ciphertext: %s", HEXBUF);

    i8 res = aead_open(&aead, &input, &output, nonce);
    if (res < 0) { return TLS_ERR_CRYPTO; }

    aead_destroy(&aead);
    memmove(ctx->io.received, ciphertext, ciphertext_length);
    secure_wipe(nonce, sizeof(nonce));

    ctx->io.bytes_processed = ciphertext_length;
    buf_to_hex(ctx->io.received, 1 << FIVE, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Plaintext: %s", HEXBUF);

    ctx->progress.state = TLS_HS_PROCESS_ENCRYPTED_EXTENSIONS;
    return TLS_OK;
}

static TlsResult tls_extract_eext(TlsHandshakeContext *restrict ctx) {
    u32 handshake_data_len;
    u8  extension_buf[TLS_EXTENSION_BUF_MAX] = {0};

    TlsHandshakeIO *restrict inout = &ctx->io;
    if (inout->received[0] != TLS_TYPE_ENCRYPTED_EXTENSIONS) { return TLS_ERR_UNEXPECTED_MESSAGE; }

    handshake_data_len = ((u32)inout->received[1] << TWO_BYTE) | ((u32)inout->received[2] << ONE_BYTE) | ((u32)inout->received[3]);
    LOG_DEBUG("Handshake data length: %u", handshake_data_len += TLS_MESSAGE_HEADER_LENGTH);
    if (handshake_data_len > 0) { memcpy(extension_buf, inout->received, handshake_data_len); }

    buf_to_hex(extension_buf, handshake_data_len, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Encrypted extensions: %s", HEXBUF);

    // Append the EncryptedExtensions to the running transcript hash
    sha256_update(&ctx->transcript, extension_buf, handshake_data_len);

    inout->carry_offset = handshake_data_len;
    ctx->progress.state = TLS_HS_PROCESS_CERTIFICATE;
    return TLS_OK;
}

static TlsResult tls_extract_certificate(TlsHandshakeContext *restrict ctx) {
    u32 handshake_data_len;
    u32 certificate_length;

    const u8 *restrict certificate_src = ctx->io.received + ctx->io.carry_offset;
    if (certificate_src[0] != TLS_TYPE_CERTIFICATE) { return TLS_ERR_UNEXPECTED_MESSAGE; }

    handshake_data_len = ((u32)certificate_src[1] << TWO_BYTE) | ((u32)certificate_src[2] << ONE_BYTE) | ((u32)certificate_src[3]);
    LOG_DEBUG("Handshake data length: %u", handshake_data_len);

    // Append Certificate to running hash
    sha256_update(&ctx->transcript, certificate_src, handshake_data_len + TLS_MESSAGE_HEADER_LENGTH);

    ctx->io.carry_offset += TLS_MESSAGE_HEADER_LENGTH;
    certificate_src += TLS_MESSAGE_HEADER_LENGTH;

    if (*certificate_src == 0x00) {
        LOG_VERBOSE("%s", "Server sent 00 Request Context, as it's not a response to Certificate Request");
        ctx->io.carry_offset++;
        certificate_src++;
    }

    certificate_length = ((u32)certificate_src[0] << TWO_BYTE) | ((u32)certificate_src[1] << ONE_BYTE) | ((u32)certificate_src[2]);
    LOG_DEBUG("Got %u bytes of certificates", certificate_length);
    ctx->io.carry_offset += certificate_length;

    certificate_src += 3;
    ctx->io.carry_offset += 3;

    certificate_length = ((u32)certificate_src[0] << TWO_BYTE) | ((u32)certificate_src[1] << ONE_BYTE) | ((u32)certificate_src[2]);
    LOG_DEBUG("Got %u bytes of certificate", certificate_length);

    certificate_src += 3;
    buf_to_hex(certificate_src, certificate_length, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Certificate: %s", HEXBUF);

    LOG_DEBUG("%" PRIu64 " bytes remain", ctx->io.bytes_received - ctx->io.carry_offset);
    ctx->progress.state = TLS_HS_PROCESS_CERTIFICATE_VERIFY;
    return TLS_OK;
}

static TlsResult tls_extract_certificate_verify(TlsHandshakeContext *restrict ctx) {
    const u8 *restrict cert_verify = ctx->io.received + ctx->io.carry_offset;
    buf_to_hex(cert_verify, ctx->io.bytes_received - ctx->io.carry_offset, HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Certificate Verify: %s", HEXBUF);

    ctx->progress.state = TLS_HS_COMPLETE;
    return TLS_OK;
}

static TlsResult tls_handshake_step(TlsConnection *restrict conn) {
    switch (conn->handshake.progress.state) {
        case TLS_HS_SEND_CLIENT_HELLO: return tls_send_client_hello(conn);
        case TLS_HS_WAIT_SERVER_HELLO: return tls_recv_server_hello(conn->socket, &conn->handshake);
        case TLS_HS_PROCESS_SERVER_HELLO: return tls_process_server_hello(&conn->handshake, &conn->cipher_suite);
        case TLS_HS_WAIT_CCS: return tls_recv_ccs(&conn->handshake, conn->socket);
        case TLS_HS_WAIT_CCS_RECORD: return tls_recv_ccs_record(&conn->handshake, conn->socket);
        case TLS_HS_WAIT_ENCRYPTED_EXTENSIONS: return tls_decrypt_all(&conn->handshake, conn->cipher_suite);
        case TLS_HS_PROCESS_ENCRYPTED_EXTENSIONS: return tls_extract_eext(&conn->handshake);
        case TLS_HS_PROCESS_CERTIFICATE: return tls_extract_certificate(&conn->handshake);
        case TLS_HS_PROCESS_CERTIFICATE_VERIFY: return tls_extract_certificate_verify(&conn->handshake);
        default: LOG_ERROR("%s", "Not Implemented Yet"); return TLS_OK;
    }
}

TlsResult tls_handshake(TlsConnection *restrict conn) {
    TlsResult result;
    if (!conn->connected) {
        LOG_ERROR("Wasn't connected to a socket! Can't perform handshake with %s", conn->hostname);
        return TLS_ERR_TRANSPORT;
    }

    while (conn->handshake.progress.state != TLS_HS_COMPLETE) {
        result = tls_handshake_step(conn);
        if (result != TLS_OK) { return result; }
    }

    return TLS_OK;
}
