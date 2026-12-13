#ifdef _MSC_VER

#include "log.h"
#include "platform.h"
#include "utils.h"

#include <Windows.h>
#include <bcrypt.h>
#include <inttypes.h>
#pragma comment(lib, "bcrypt.lib")

i8 generate_random_bytes(u64 num_bytes, u8 *restrict buffer) {
    NTSTATUS status = BCryptGenRandom(NULL, buffer, (ULONG)num_bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    if (status != 0) {
        LOG_ERROR("Failed to generate %" PRIu64 "random bytes! NTSTATUS: 0x%08lx", num_bytes, (unsigned long)status);
        return -1;
    }

    LOG_DEBUG("Successfully generated crptographically safe %" PRIu64 "random bytes", num_bytes);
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

#else
__attribute__((unused)) static void dont_flag(void);
#endif
