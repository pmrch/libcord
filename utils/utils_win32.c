#ifdef _MSC_VER

#include "log.h"
#include "platform.h"
#include "utils.h"

#include <Windows.h>
#include <bcrypt.h>
#include <inttypes.h>
#include <stdio.h>

#pragma comment(lib, "bcrypt.lib")

i8 generate_random_bytes(u64 num_bytes, u8 *restrict buffer) {
    NTSTATUS status = BCryptGenRandom(NULL, buffer, (ULONG)num_bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status != 0) {
        LOG_ERROR("Failed to generate %" PRIu64 "random bytes! NTSTATUS: 0x%08lx", num_bytes, (unsigned long)status);
        return -1;
    }

    return 0;
}

void start_timer(Timer *timer) {
    QueryPerformanceFrequency(&timer->freq);
    QueryPerformanceCounter(&timer->start);
}

void end_timer(Timer *timer) { QueryPerformanceCounter(&timer->end); }

double get_timer_ns(Timer *timer) {
    LARGE_INTEGER elapsed = {0};
    elapsed.QuadPart      = timer->end.QuadPart - timer->start.QuadPart;
    double result         = ((double)elapsed.QuadPart) / ((double)timer->freq.QuadPart);
    return result * ONE_BILLION;
}

void write_buf_to_file(str_ref FILENAME, ro_bytes_r src, u64 src_len) {
    FILE *out_bin = fopen(FILENAME, "wb");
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

#else
static inline int not_empty(void) { return 0; }
#endif
