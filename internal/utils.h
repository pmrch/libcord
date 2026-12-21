#ifndef UTILS_H
#define UTILS_H

#define EXECUTE_SCOPED
#define FOPEN_BUF_MAX 4096U

#define MIN(x, y) ((x) < (y) ? (x) : (y))
#define MAX(x, y) ((x) > (y) ? (x) : (y))

struct StackFile;

#include "constants.h"
#include "types.h"

#include <string.h>

static const char HEX_TABLE[BITS16]       = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
static const char HEX_TABLE_UPPER[BITS16] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

typedef enum {
    UPPERCASE,
    LOWERCASE,
    UPPERCASE_SPACE,
    LOWERCASE_SPACE
} HexFormattingOption;

#ifndef __SIZEOF_INT128__
u128 u128_add(u128 left, u128 right);
u128 u128_add_u64(u128 num_a, u64 num_b);

u128 u128_shr51(u128 num_a);

#else
static inline u128 u64_to_u128(u64 low, u64 high) { return (((u128)high << BITS64) | low); }

static inline u64 u128_high(u128 num) { return (u64)(num >> BITS64); }
static inline u64 u128_low(u128 num) { return (u64)num; }

static inline u128 mul_u64(u64 term1, u64 term2) { return (u128)term1 * (u128)term2; }
static inline u128 u128_add(u128 term1, u128 term2) { return term1 + term2; }

static inline u128 u128_shr51(u128 num) { return num >> LIMB_SIZE; }
static inline u128 u128_shrn(u128 num, u8 n) { return num >> n; }
static inline u64  u128_shr64(u128 num, const u8 SHIFT) { return (u64)(num >> SHIFT); }
#endif

void write_buf_to_file(str_ref FILENAME, ro_bytes_r src, u64 src_len);

// out must be at least be able to contain characters xxx.xxx.xxx.xxx
// so it must be able to hold 16 characters including null-terminator
void get_formatted_ipv4(u32 word, u8 *restrict out);

// Generates cryptographically safe random bytes using the OS RNG
i8 generate_random_bytes(u64 num_bytes, u8 *restrict buffer);

// musl libc fopen() calls fdopen() which allocates on heap temporarily
// so this is trying to sidestep the problem
i32 fdopen_stack(struct StackFile *restrict file, i32 fdesc, const char *restrict mode, u8 *buf, u64 bufsize);

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static inline void buf_to_hex(const u8 *restrict buf, u64 buflen, char *restrict hex, u64 hex_cap, HexFormattingOption option) {
    u8 is_lowercase    = option == LOWERCASE || option == LOWERCASE_SPACE;
    u8 need_whitespace = option == LOWERCASE_SPACE || option == UPPERCASE_SPACE;
    u8 iter_step_len   = need_whitespace ? 3 : 2;

    u16 local_offset = 0;
    u64 required_cap = (hex_cap - 1) / iter_step_len;
    u64 iter_count   = buflen < required_cap ? buflen : required_cap;

    if (hex_cap == 0) { return; }
    memset(hex, 0, hex_cap);

    const char *const HEX_TABLE_LOCAL = is_lowercase ? HEX_TABLE : HEX_TABLE_UPPER;
    for (u64 i = 0; i < iter_count; i++) {
        u8 cur_byte = buf[i];

        hex[local_offset++] = HEX_TABLE_LOCAL[(cur_byte >> 4) & MASK_TOP4];
        hex[local_offset++] = HEX_TABLE_LOCAL[cur_byte & MASK_TOP4];
        if (need_whitespace && i < iter_count - 1) { hex[local_offset++] = ' '; }
    }

    hex[local_offset] = '\0';
}

static inline u16 generate_random_u16(void) {
    u8 bytes[2] = {0};
    generate_random_bytes(2, bytes);
    i32 result = ((u16)bytes[0] << ONE_BYTE) | (u16)bytes[1];
    return (u16)result;
}

// Converts 8 Little Endian bytes into 64-bit unsigned integer
static inline u64 load_le64(const u8 *restrict bytes) {
    u64 result = 0;
    for (u8 i = 0; i < ONE_BYTE; i++) { result |= ((u64)bytes[i] << (ONE_BYTE * i)); }
    return result;
}

// Bytes here is 4 bytes, the size of a 32-bit unsigned integer
static inline u32 load_le32(const u8 *restrict bytes) {
    return (u32)bytes[0] | ((u32)bytes[1] << ONE_BYTE) | ((u32)bytes[2] << TWO_BYTE) | ((u32)bytes[3] << THREE_BYTE);
}

static inline u32 load_be32(const u8 *restrict bytes) {
    return ((u32)bytes[0] << THREE_BYTE) | ((u32)bytes[1] << TWO_BYTE) | ((u32)bytes[2] << ONE_BYTE) | (u32)bytes[3];
}

static inline void store_be32(u8 *buf, u32 src) {
    buf[0] = (u8)(src >> THREE_BYTE);
    buf[1] = (u8)(src >> TWO_BYTE);
    buf[2] = (u8)(src >> ONE_BYTE);
    buf[3] = (u8)(src);
}

static inline void store_le32(u32 input, u8 *restrict out) {
    out[0] = input & MASK_BYTE;
    out[1] = (input >> ONE_BYTE) & MASK_BYTE;
    out[2] = (input >> TWO_BYTE) & MASK_BYTE;
    out[3] = (input >> THREE_BYTE) & MASK_BYTE;
}

// Converts 64-bit unsigned integer into 8 Big Endian bytes
static inline void store_be64(u64 value, u8 *restrict out) {
    for (u8 i = 0; i < ONE_BYTE; i++) { out[i] = (u8)(value >> (ONE_BYTE * (ONE_BYTE - i - 1))) & MASK_BYTE; }
}

// Converts 64-bit unsigned integer into 8 Little Endian bytes
static inline void store_le64(u64 value, u8 *restrict out) {
    for (u8 i = 0; i < ONE_BYTE; i++) { out[i] = (u8)(value >> (ONE_BYTE * i)) & MASK_BYTE; }
}

// Helper to convert hex ASCII character to 4-bit integer
static inline u8 hex_val(char ascii_char) {
    if (ascii_char >= '0' && ascii_char <= '9') { return (u8)(ascii_char - '0'); }
    if (ascii_char >= 'a' && ascii_char <= 'f') { return (u8)((u8)(ascii_char - 'a') + ASCII_OFFSET); }
    if (ascii_char >= 'A' && ascii_char <= 'F') { return (u8)((u8)(ascii_char - 'A') + ASCII_OFFSET); }
    return 0;
}

// Convert a 64-character hex string into a 32-byte array (Little-Endian)
// output parameter bytes must be exactly 32-bytes big
static inline void hex_to_bytes(const char *restrict hex, u8 *restrict bytes, u64 len) {
    for (u64 i = 0; i < len; i++) { bytes[i] = (u8)((hex_val(hex[2 * i]) << 4) | hex_val(hex[(2 * i) + 1])); }
}

static inline void u16_append(u16 num, u8 *restrict buffer, u16 *restrict offset) {
    u16 local_off       = *offset;
    buffer[local_off++] = (num >> ONE_BYTE) & MASK_BYTE;
    buffer[local_off++] = num & MASK_BYTE;

    *offset = local_off;
}

#endif
