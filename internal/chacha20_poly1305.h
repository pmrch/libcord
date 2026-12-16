#ifndef CDISCORD_CHACHA20_POLY1305_H
#define CDISCORD_CHACHA20_POLY1305_H

#include "types.h"

void poly1305_keygen(const u8 *restrict key, u8 *restrict out, const u8 *restrict nonce);

#endif
