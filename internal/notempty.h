#ifndef NOTEMPTY_H
#define NOTEMPTY_H

#if !defined(_MSC_VER) || defined(__clang__)
__attribute__((unused)) static inline int not_empty(void);
#else
static inline int not_empty(void);
#endif

#endif
