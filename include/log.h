#ifndef LOG_H
#define LOG_H

#ifndef LOG_LEVEL
#define LOG_LEVEL 0
#endif

#ifdef _MSC_VER
#include <stdio.h>
static inline void flockfile(FILE *file) { _lock_file(file); }
static inline void funlockfile(FILE *file) { _unlock_file(file); }
#endif

#ifndef PRINTF_LIKE
#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(fmt_idx, first_arg) __attribute__((format(printf, fmt_idx, first_arg)))
#else
#define PRINTF_LIKE(fmt_idx, first_arg)
#endif
#endif

#define LOGTYPE static inline void PRINTF_LIKE(6, 7)
#define LOG_BUF_MAX 8192u

#if LOG_LEVEL <= 0
#define LOG_VERBOSE(fmt, ...) log_internal("\x1b[35m", 0, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__)
#else
#define LOG_VERBOSE(fmt, ...) ((void)0)
#endif

#if LOG_LEVEL <= 1
#define LOG_DEBUG(fmt, ...) log_internal("\x1b[36m", 1, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__)
#else
#define LOG_DEBUG(fmt, ...) ((void)0)
#endif

#if LOG_LEVEL <= 2
#define LOG_INFO(fmt, ...) log_internal("\x1b[32m", 2, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__)
#else
#define LOG_INFO(fmt, ...) ((void)0)
#endif

#if LOG_LEVEL <= 3
#define LOG_WARN(fmt, ...) log_internal("\x1b[33m", 3, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__)
#else
#define LOG_WARN(fmt, ...) ((void)0)
#endif

#if LOG_LEVEL <= 4
#define LOG_ERROR(fmt, ...) log_internal("\x1b[31m", 4, __func__, __LINE__, __FILE__, fmt, __VA_ARGS__)
#else
#define LOG_ERROR(fmt, ...) ((void)0)
#endif

#include "types.h"
#include <stdarg.h>
#include <stdio.h>

#ifndef _MSC_VER
#undef stderr
#endif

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
    char    printbuf[LOG_BUF_MAX];
    va_list args;

    i64 offset = snprintf(printbuf, LOG_BUF_MAX, "%s[%s]\x1b[0m: [%s:%d:%s]: ", color, get_level(level), FIL, line, func);

    if (offset < 0) { offset = 0; }
    if ((u64)offset >= LOG_BUF_MAX) { offset = LOG_BUF_MAX - 1; }

    va_start(args, fmt);
    i64 written = vsnprintf(printbuf + (u64)offset, LOG_BUF_MAX - (u64)offset, fmt, args);
    va_end(args);

    u64 total = (u64)offset + (written < 0 ? 0 : (u64)written);
    if (total >= LOG_BUF_MAX - 1) {
        // truncated — mark it so you know in the output
        printbuf[LOG_BUF_MAX - 2] = '~';
        printbuf[LOG_BUF_MAX - 1] = '\0';
    }

    flockfile(stderr);
    (void)fwrite(printbuf, 1, (total > LOG_BUF_MAX) ? LOG_BUF_MAX : total, stderr);
    (void)fputc('\n', stderr);
    funlockfile(stderr);
}

#endif
