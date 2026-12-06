CC = clang

DONNA_CFLAGS = -std=c99 -O2 -w -D_POSIX_C_SOURCE=200809L
STRICT_FLAGS ?=  -Wall -Wno-jump-misses-init -Wno-unsafe-buffer-usage -Wno-declaration-after-statement -Wno-c++-keyword -Wno-padded
CFLAGS = -std=c99 -O2 -D_POSIX_C_SOURCE=200809L -g -I../include -I../internal -I../deps/donna $(STRICT_FLAGS)

LDFLAGS = -L../lib -lcord
TESTS_SRC := $(wildcard test_*.c)

TESTS := $(patsubst %.c,%,$(TESTS_SRC))

all: $(TESTS)

../deps/donna/curve25519_donna.o: ../deps/donna/curve25519_donna.c
	$(CC) $(DONNA_CFLAGS) -c $< -o $@

test_fe: test_fe.c ../deps/donna/curve25519_donna.o
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

test_chacha20_diff: test_chacha20_diff.c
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
