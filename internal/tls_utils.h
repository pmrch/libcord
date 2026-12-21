#ifndef CDISCORD_TLS_UTILS_H
#define CDISCORD_TLS_UTILS_H

#include "tls.h"

void derive_server_shared_secret(TlsKeyExchange *restrict kex, TlsHandshakeIO *restrict in_out);
void calculate_handshake_keys(TlsHandshakeContext *restrict ctx);

TlsResult generate_client_keypair(TlsKeyExchange *restrict kex);

u16 get_cipher(const u8 *restrict buf, u64 buflen);
u16 get_application_data_len(sock_type_t sock_fd, u8 *restrict received, u64 maxlen, i64 *restrict b_received);

TlsResult decode_server_pubkey(const u8 *restrict buf, u64 resp_len, u8 *restrict pubkey_out);

#endif
