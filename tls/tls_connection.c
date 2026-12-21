#include "log.h"
#include "platform.h"
#include "resolve.h"
#include "tls.h"
#include "types.h"
#include "utils.h"

TlsResult tls_connect(TlsConnection *restrict conn, const char *restrict hostname, u16 port) {
    u32 addresses[DECODED_ANSWERS] = {0};

    u32 main_addr;
    u8  num_decoded;

    memset(conn, 0, sizeof(*conn));
    conn->socket = socket(AF_INET, RSOCK_TCP_TYPE, 0);
    memcpy(conn->hostname, hostname, strlen(hostname));

    conn->connected = 0;
    if (sock_create_fail(conn->socket)) {
        LOG_ERROR("%s", "Failed to create the UDP socket");
        conn->socket = 0;
        return TLS_ERR_TRANSPORT;
    }

    get_addr_ipv4(hostname, addresses, &num_decoded);
    main_addr = addresses[0];

    saddr_in  addr = {.sin_addr.s_addr = htonl(main_addr), .sin_port = htons(port), .sin_family = AF_INET};
    socklen_t len  = sizeof(addr);

    if (sock_conn_fail(connect(conn->socket, (saddr *)&addr, len))) {
        char ipv[BITS16] = {0};
        get_formatted_ipv4(ntohl(addr.sin_addr.s_addr), (u8 *)ipv);

        LOG_ERROR("Failed to connect to server: %s, error code: %d, fd: %li. Closing socket", ipv, GET_ERROR_CODE, (long)conn->socket);
        sock_close(conn->socket);
        return TLS_ERR_TRANSPORT;
    }

    conn->connected = 1;
    LOG_INFO("Successfully established TCP connection to: %s", hostname);
    return TLS_OK;
}
