CC = clang

DONNA_CFLAGS = -std=c99 -O3 -w -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE
STRICT_FLAGS ?=  -Wall -Wno-jump-misses-init -Wno-unsafe-buffer-usage -Wno-declaration-after-statement -Wno-c++-keyword -Wno-padded
DEFINES = -D_POSIX_C_SOURCE=200809L -DLOG_LEVEL=0 -D_GNU_SOURCE

#CFLAGS = -std=c99 -O3 $(DEFINES) -g -I../include -I../internal -I../deps/donna $(STRICT_FLAGS)
#LDFLAGS = -L../lib -lcord -flto

SAN_FLAGS = -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
CFLAGS    = -std=c99 -O1 $(DEFINES) -g -I../include -I../internal -I../deps/donna $(STRICT_FLAGS) $(SAN_FLAGS)
LDFLAGS   = -L../lib -lcord $(SAN_FLAGS)

TESTS_SRC := $(wildcard test_*.c)

TESTS := $(patsubst %.c,%,$(TESTS_SRC))

all: $(TESTS)

../deps/donna/curve25519_donna.o: ../deps/donna/curve25519_donna.c
	$(CC) $(DONNA_CFLAGS) -c $< -o $@

test_fe: test_fe.c ../deps/donna/curve25519_donna.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test_chacha20_diff: test_chacha20_diff.c
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS) -lsodium

test_poly1305: test_poly1305.c
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS) -lsodium

test_keygen: test_keygen.c
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS) -lsodium

%: %.c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

test: all
	@fail=0; for t in $(TESTS); do \
		echo "=== $$t ==="; ./$$t || fail=1; \
	done; exit $$fail

clean:
	@rm -f $(TESTS)

.PHONY: all test clean
