#include "aead.h"
#include "http.h"
#include "log.h"
#include "poly1305.h"
#include "utils.h"

#include <stdio.h>

#define ADDR "pdev2k.uk"

static char HEXBUF[512] = {0};

static const uint8_t nonce[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
static const uint8_t key[32]   = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
                                  0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};

struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State {
    unsigned char bytes[AEAD_SEND_STATE_SIZE];
};

int main(void) {
    init_sock_frame();

    // connect_to_server(ADDR);
    destroy_sock_frame();

    uint8_t poly_key[32];

    FILE *fil = fopen("out.bin", "wb");
    if (fil == NULL) { return -1; }

    poly1305_keygen(key, poly_key, nonce);
    buf_to_hex(poly_key, sizeof(poly_key), HEXBUF, sizeof(HEXBUF), LOWERCASE_SPACE);
    LOG_DEBUG("Got key: %s", HEXBUF);

    u64 res = fwrite(poly_key, sizeof(poly_key[0]), sizeof(poly_key), fil);
    if (res == 0) {
        LOG_ERROR("Wrote nothing into res: %d", 0);
        return -1;
    }

    // New test
    const u8 text[]  = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const u8 aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};

    AEAD_State state = {0};
    aead_init(&state, key, CHACHA20_POLY1305_SHA256, (const u8[]){0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47});

    u8 out_ct[sizeof(text)];
    u8 out_tag[16];

    SealIn  input  = {aad, text, NULL, 12, sizeof(text) - 1};
    SealOut output = {out_ct, out_tag};

    i8 ress = aead_seal(&state, &input, &output);
    LOG_DEBUG("Got %d", ress);

    i32 ret = fflush(fil) + fclose(fil);
    return ret;
}
