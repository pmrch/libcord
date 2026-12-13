#ifndef LOG_H
#define LOG_H

#ifndef LOG_LEVEL
#define LOG_LEVEL 0
#endif

#ifndef PRINTF_LIKE
#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(fmt_idx, first_arg) __attribute__((format(printf, fmt_idx, first_arg)))
#else
#define PRINTF_LIKE(fmt_idx, first_arg)
#endif
#endif

#define LOGTYPE static inline void PRINTF_LIKE(6, 7)
#define LOG_VERBOSE(fmt, ...) do { if (LOG_LEVEL <= 0) { log_internal("\x1b[35m", 0, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__); }} while (0)
#define LOG_DEBUG(fmt, ...)   do { if (LOG_LEVEL <= 1) { log_internal("\x1b[36m", 1, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__); }} while (0)
#define LOG_INFO(fmt, ...)    do { if (LOG_LEVEL <= 2) { log_internal("\x1b[32m", 2, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__); }} while (0)
#define LOG_WARN(fmt, ...)    do { if (LOG_LEVEL <= 3) { log_internal("\x1b[33m", 3, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__); }} while (0)
#define LOG_ERROR(fmt, ...)   do { if (LOG_LEVEL <= 4) { log_internal("\x1b[31m", 4, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__); }} while (0)

#include "types.h"
#include <stdarg.h>
#include <stdio.h>

#ifndef _MSC_VER
#undef stderr
#endif

static inline void do_nothing(void) {}

// clang-format off
static const char *get_level(i32 level) {
    switch (level) {
        case 0: return "VERBOSE";
        case 1: return "DEBUG";
        case 2: return "INFO";
        case 3: return "WARN";
        case 4: return "ERROR";
        default: return "VERBOSE";
    }
}
// clang-format on
LOGTYPE log_internal(const char *color, i32 level, const char *func, i32 line, const char *const FIL, const char *fmt, ...) {
    if (level < LOG_LEVEL) { return; }

    va_list args;
    va_start(args, fmt);

    // Unlikely for any of these to fail, clang-tidy is paranoid
    (void)fprintf(stderr, "%s[%s]\x1b[0m: [%s:%d:%s]: ", color, get_level(level), FIL, line, func);
    (void)vfprintf(stderr, fmt, args);
    (void)fprintf(stderr, "\n");
    va_end(args);
}

#endif
