#include "utils.h"
#include "log.h"
#include "types.h"

#define ONE_HUNDRED 100ULL

// 4 bytes sctrictly as output
static inline void ipv4_word_to_bytes(u32 word, u8 *restrict bytes) {
    bytes[0] = word >> OCT1 & IPV4;
    bytes[1] = word >> OCT2 & IPV4;
    bytes[2] = word >> OCT3 & IPV4;
    bytes[3] = word & IPV4;
}

// out parameter must be able to hold 16 characters including null-terminator
void get_formatted_ipv4(u32 word, u8 *restrict out) {
    if (word == 0) { LOG_WARN("%s", "Input IPv4 word was 0, potentially a mistake, unless intentetional."); }

    u8 bytes[4];
    ipv4_word_to_bytes(word, bytes);

    // digits of an IPv4 address in ASCII range from 48 to 57
    u8 offset = 0;
    for (u8 i = 0; i < 4; i++) {
        u8 hundr = bytes[i] / ONE_HUNDRED; // clang-format off
        u8 hundreds = ONE_HUNDRED * hundr; // clang-format on

        u8 tens = (bytes[i] - hundreds) / TEN;
        u8 ones = (bytes[i] - (hundreds + (TEN * tens)));

        if (hundr == 0 && tens == 0) {
            out[0 + offset] = '0' + ones;
            out[1 + offset] = '.';
            offset += 2;
        } else if (hundr == 0) {
            out[0 + offset] = '0' + tens;
            out[1 + offset] = '0' + ones;
            out[2 + offset] = '.';
            offset += 3;
        } else {
            out[0 + offset] = '0' + hundr;
            out[1 + offset] = '0' + tens;
            out[2 + offset] = '0' + ones;
            out[3 + offset] = '.';
            offset += 4;
        }
    }

    out[offset - 1] = '\0';
}

void write_buf_to_file(str_ref FILENAME, ro_bytes_r src, u64 src_len) {
    FILE *out_bin = fopen(FILENAME, "wbe");
    if (fwrite(src, 1, src_len, out_bin) != src_len) {
        LOG_ERROR("Failed to write buffer to bin file %s", FILENAME);
        return;
    }

    if (fflush(out_bin) != 0) {
        LOG_ERROR("Failed to flush bytes to file %s", FILENAME);
        (void)fclose(out_bin);
    }

    (void)fclose(out_bin);
}
