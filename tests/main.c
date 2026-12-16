#include "chacha20_poly1305.h"
#include "http.h"
#include "log.h"
#include "platform.h"
#include "utils.h"

#include <fcntl.h>
#include <unistd.h>

#define ADDR "example.com"

static char HEXBUF[512] = {0};

int main(void) {
    init_sock_frame();

    // connect_to_server(ADDR);
    destroy_sock_frame();

    uint8_t key[32]   = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
                         0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};
    uint8_t nonce[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    uint8_t poly_key[32];

    i32 ffd = open("out.bin", O_WRONLY | O_CLOEXEC | O_CREAT, 0644);
    if (ffd == -1) { return -1; }

    poly1305_keygen(key, poly_key, nonce);
    buf_to_hex(poly_key, sizeof(poly_key), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Got key: %s", HEXBUF);

    i64 res = write(ffd, poly_key, sizeof(poly_key));
    if (res < 0) { return -1; }

    close(ffd);
    return 0;
}
