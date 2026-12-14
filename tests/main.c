#include "constants.h"
#include "crypt.h"
#include "http.h"
#include "platform.h"
#include "poly1305.h"
#include "tls.h"
#include "utils.h"

#include <stdio.h>

#define ADDR "example.com"
#define HELLO_SIZE 512

int main(void) {
    INIT_SOCK();

    u8 private_key[X25519_KEYSIYZE] = {0};
    u8 public_key[X25519_KEYSIYZE]  = {0};
    u8 basepoint[X25519_KEYSIYZE]   = {NINE};

    fe51 output_field = {0};

    generate_random_bytes(BITS32, private_key);
    curve25519(private_key, basepoint, output_field);

    encode_u_coordinate(public_key, output_field);

    u8  hello_buf[HELLO_SIZE] = {0};
    u16 client_hello_len      = build_client_hello(hello_buf, ADDR, sizeof(ADDR) - 1, public_key);

    // connect_to_server(ADDR, hello_buf, client_hello_len, private_key);
    printf("\n");
    char buf[POLY1305_STATE_SIZE] = {0};

    u8 key[32], out[16];
    hex_to_bytes("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32);
    struct Poly1305State *state = make_poly1305_state(buf, sizeof(buf));

    poly1305_init(state, key);
    poly1305_update(state, (const u8 *)"Cryptographic Forum Research Group", 34);
    poly1305_finish(state, out);

    for (u8 i = 0; i < 16; i++) { printf("%02x ", out[i]); }
    printf("\n");

    DESTROY_SOCK_FRAME();
    return 0;
}
