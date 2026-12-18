#include "aead.h"
#include "http.h"
#include "log.h"
#include "poly1305.h"
#include "utils.h"

#include <stdio.h>

#define ADDR "pdev2k.uk"

static char HEXBUF[512] = {0};

// static const uint8_t nonce[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
static const uint8_t key[32] = {0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
                                0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f};

struct ALIGN(AEAD_STATE_ALIGNMENT) AEAD_State {
    unsigned char bytes[AEAD_SEND_STATE_SIZE];
};

int main(void) {
    init_sock_frame();

    // connect_to_server(ADDR);
    destroy_sock_frame();

    // New test
    const u8 text[]  = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const u8 aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
    const u8 server_iv[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};

    AEAD_State state = {0};
    aead_init(&state, key, CHACHA20_POLY1305_SHA256, server_iv);

    u8 out_ct[sizeof(text)];
    u8 nonce[12];
    u8 out_tag[16];

    SealIn  input  = {.aad = aad, .plaintext = text, .server_iv = NULL, .aad_len = 12, .plaintext_len = (sizeof(text) - 1)};
    SealOut output = {.ciphertext = out_ct, .tag = out_tag, .nonce = nonce};

    aead_seal(&state, &input, &output);
    write_buf_to_file("out.bin", out_tag, sizeof(out_tag));

    u8      plain[sizeof(text)];
    OpenOut open_out = {.plaintext = plain, .tag = out_tag, .ciphertext = out_ct};
    if (aead_open(&state, &input, &open_out, nonce) < 0) { return -1; }

    LOG_DEBUG("%s", plain);
    return 0;
}
