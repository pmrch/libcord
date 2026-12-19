#include "aead.h"
#include "chacha20.h"
#include "poly1305.h"
#include "types.h"
#include "utils.h"

void poly1305_keygen(const u8 *restrict key, u8 *restrict out, const u8 *restrict nonce) {
    ChaCha20State state;

    chacha20_init(&state, key, 0, nonce);
    chacha20_block(&state);

    chacha20_get_serialized_n(&state, out, POLY1305_KEY_SIZE);
    chacha20_destroy(&state);
}

i8 compute_chacha20_poly1305_tag(ro_bytes_r key, SealIn *restrict input, SealOut *restrict out, ro_bytes_r nonce) {
    Poly1305State poly1305_state;

    u64 scratch_len;
    u8  poly_key[POLY1305_KEY_SIZE];
    u8  scratch_buf[1 << 4];

    // Extract the buffers
    const u8 *restrict ctext = out->ciphertext;
    const u8 *restrict aad   = input->aad;
    u8 *restrict tag         = out->tag;

    // Generate the one-time Poly1305 key and init state
    poly1305_keygen(key, poly_key, nonce);

    // Compute the tag
    poly1305_init(&poly1305_state, poly_key);

    /* Append AAD and its pad */
    scratch_len = pad16(input->aad_len, scratch_buf);
    poly1305_update(&poly1305_state, aad, input->aad_len);
    poly1305_update(&poly1305_state, scratch_buf, scratch_len);

    /* Append plaintext and its pad */
    scratch_len = pad16(input->plaintext_len, scratch_buf);
    poly1305_update(&poly1305_state, ctext, input->plaintext_len);
    poly1305_update(&poly1305_state, scratch_buf, scratch_len);

    /* Append AAD length and plaintext length */
    store_le64(input->aad_len, scratch_buf);
    poly1305_update(&poly1305_state, scratch_buf, sizeof(u64));
    store_le64(input->plaintext_len, scratch_buf);
    poly1305_update(&poly1305_state, scratch_buf, sizeof(u64));

    // Finish and clean up
    poly1305_finish(&poly1305_state, tag);
    poly1305_destroy(&poly1305_state);

    // Clean up the nonce and key
    secure_wipe(poly_key, sizeof(poly_key));
    return 0;
}

i8 chacha20_poly1305_seal(ro_bytes_r key, u32 send_counter, ro_bytes_r nonce, rw_bytes_r ciphertext, ro_bytes_r plaintext, u64 pt_len) {
    ChaCha20State chacha20_state;
    i8            encrypt_result;

    chacha20_init(&chacha20_state, key, send_counter, nonce);
    encrypt_result = chacha20_encrypt(&chacha20_state, plaintext, pt_len, ciphertext);
    chacha20_destroy(&chacha20_state);

    if (encrypt_result < 0) {
        LOG_ERROR("ChaCha20 encryption failed within AEAD sealing. Error code: %d", encrypt_result);
        secure_wipe(ciphertext, pt_len);
        return encrypt_result;
    }

    return 0;
}

i8 chacha20_poly1305_open(u8 *restrict key, SealIn *restrict input, OpenOut *restrict out, ro_bytes_r nonce) {
    ChaCha20State chacha20_state;

    i8 encrypt_result;
    u8 computed_tag[1 << 4];

    SealOut sout = {.ciphertext = out->ciphertext, .tag = computed_tag};
    compute_chacha20_poly1305_tag(key, input, &sout, nonce);

    if (poly1305_tags_equal(out->tag, computed_tag, sizeof(computed_tag)) == 0) {
        LOG_ERROR("%s", "TAGS DIDN'T MATCH!");
        secure_wipe(out->ciphertext, input->plaintext_len);
        secure_wipe(computed_tag, sizeof(computed_tag));
        return -1;
    }

    // Encrypt the plaintext
    chacha20_init(&chacha20_state, key, 1, nonce);
    encrypt_result = chacha20_encrypt(&chacha20_state, out->ciphertext, input->plaintext_len, out->plaintext);
    chacha20_destroy(&chacha20_state);

    if (encrypt_result < 0) {
        LOG_ERROR("ChaCha20 encryption failed within AEAD sealing. Error code: %d", encrypt_result);
        secure_wipe(out->ciphertext, input->plaintext_len);
        secure_wipe(computed_tag, sizeof(computed_tag));
        return encrypt_result;
    }

    secure_wipe(out->ciphertext, input->plaintext_len);
    return 0;
}
