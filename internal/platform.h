#ifndef PLATFORM_H
#define PLATFORM_H

#include "types.h"

static inline u8 sock_create_fail(sock_type_t sock_fd);

#ifdef _WIN32
#include "win32.h"
#else
#include "posix.h"
#endif

void   start_timer(Timer *timer);
void   end_timer(Timer *timer);
double get_timer_ns(Timer *timer);

#endif
