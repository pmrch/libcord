#include "platform.h"
#include "types.h"
#include "utils.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

//__func__, __LINE__, __FILE__
#undef LOG_ERROR

#ifdef stderr
#undef stderr
#endif

#define LOG_ERROR(fmt, ...) ((void)fprintf(stderr, "\x1b[31m[ERROR]: [%s:%d:%s]" fmt, __func__, __LINE__, __FILE__, __VA_ARGS__))
typedef struct winsize Winsize;

// NOLINTBEGIN(concurrency-mt-unsafe)
i8 generate_random_bytes(u64 num_bytes, u8 *restrict buffer) {
    if (buffer == NULL) {
        LOG_ERROR("%s", "Cannot generate random into a NULL buffer!");
        return -1;
    }

    i32 f_desc = open("/dev/urandom", O_CLOEXEC | O_RDONLY);
    if (f_desc < 0) {
        LOG_ERROR("Failed to open urandom: %s", strerror(errno));
        return -1;
    }

    i64 read_bytes = read(f_desc, buffer, num_bytes); // clang-format on
    close(f_desc);

    if (read_bytes < 0) {
        LOG_ERROR("Failed to read urandom: %s", strerror(errno));
        return -1;
    }

    return 0;
}

// NOLINTEND(concurrency-mt-unsafe)
// Timer specific code
void   start_timer(Timer *timer) { clock_gettime(CLOCK_MONOTONIC, &timer->start); }
void   end_timer(Timer *timer) { clock_gettime(CLOCK_MONOTONIC, &timer->end); }
double get_timer_ns(Timer *timer) { return get_clk_ns(&timer->start, &timer->end); }

void write_buf_to_file(str_ref FILENAME, ro_bytes_r src, u64 src_len) {
    i32 file_d = open(FILENAME, O_CLOEXEC | O_WRONLY | O_CREAT);
    if (file_d < 0) { return; }

    if (write(file_d, src, src_len) < 0) {
        LOG_ERROR("Failed to write buffer to bin file %s", FILENAME);
        return;
    }

    close(file_d);
}
