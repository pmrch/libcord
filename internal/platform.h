#ifndef PLATFORM_H
#define PLATFORM_H

#include "types.h"

#ifdef _WIN32
#include "win32.h"
#else
#include "posix.h"
#endif

#undef NULL
#define NULL ((void *)0)

void   start_timer(Timer *timer);
void   end_timer(Timer *timer);
double get_timer_ns(Timer *timer);

static inline void secure_wipe_all(void *restrict *objects, u64 *restrict object_sizes, u64 num_objs) {
    if (object_sizes == NULL) { return; }

    for (u64 i = 0; i < num_objs; i++) {
        if (objects[i] == NULL) { continue; }
        secure_wipe(objects[i], object_sizes[i]);
    }
}

#endif
