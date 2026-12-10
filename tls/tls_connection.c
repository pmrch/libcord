#include "log.h"
#include "platform.h"
#include "resolve.h"
#include "tls.h"
#include "utils.h"

#define HTTPS_PORT 443

i32 tls_connect(TlsConnection *restrict conn, const char *restrict hostname) {
    conn->socket = socket(AF_INET, RSOCK_STREAM_TYPE, 0);
    if (SOCK_CREATE_FAIL(conn->socket)) {
        LOG_ERROR("%s", "Failed to create the socket");
        conn->socket = 0;
        return -1;
    }

    u32 addresses[DECODED_ANSWERS] = {0};
    u8  num_decoded;

    LOG_DEBUG("Got hostname: %s", hostname);
    get_addr_ipv4(hostname, addresses, &num_decoded);
    u32 main_addr = addresses[0];

    saddr_in  addr = {.sin_addr.s_addr = htonl(main_addr), .sin_port = htons(HTTPS_PORT), .sin_family = AF_INET};
    socklen_t len  = sizeof(addr);

    if (SOCK_CONN_FAIL(connect(conn->socket, (saddr *)&addr, len))) {
        char ipv[BITS16] = {0};
        get_formatted_ipv4(ntohl(addr.sin_addr.s_addr), (u8 *)ipv);

        LOG_ERROR("Failed to connect to server: %s, error code: %d, fd: %li. Closing socket", ipv, GET_ERROR_CODE, (long)conn->socket);
        sock_close(conn->socket);
        return -1;
    }

    return 0;
}
