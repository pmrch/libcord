#include "constants.h"
#include "crypt.h"
#include "http.h"
#include "platform.h"
#include "poly1305.h"
#include "tls.h"
#include "utils.h"

#include "sha256.h"

#include <stdio.h>

#define ADDR "discord.com"
#define HELLO_SIZE 512

static const uint8_t NONCE[12] = {0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00};
static const uint8_t KEY[32]   = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
                                  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

int main(void) {
    /*INIT_SOCK();

    u8 private_key[BITS32] = {0};
    u8 public_key[BITS32]  = {0};
    u8 basepoint[BITS32]   = {NINE};

    fe51 output_field = {0};

    generate_random_bytes(BITS32, private_key);
    curve25519(private_key, basepoint, output_field);

    encode_u_coordinate(public_key, output_field);

    u8  hello_buf[HELLO_SIZE] = {0};
    u16 client_hello_len      = build_client_hello(hello_buf, ADDR, sizeof(ADDR) - 1, public_key);

    connect_to_server(ADDR, hello_buf, client_hello_len, private_key);
    printf("\n");*/

    ChaCha20State state = {0};
    chacha20_init(&state, KEY, NONCE);

    for (u8 i = 0; i < 16; i++) {
        if (i % 4 == 0) { printf("\n"); }
        printf("0x%08x ", state.words[i]);
    }

    return 0;
}
