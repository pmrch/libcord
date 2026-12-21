CC = clang

DEFINES = -D_POSIX_C_SOURCE=200809L -DLOG_LEVEL=0 -D_GNU_SOURCE
EXCLUDED_WARNS = -Wno-covered-switch-default -Wno-unsafe-buffer-usage -Wno-declaration-after-statement -Wno-padded

DEBUG_FLAGS = -g -O1 -fsanitize=address,leak,undefined -fno-omit-frame-pointer
STRICT_FLAGS = -Weverything -Wall $(EXCLUDED_WARNS)
OPT = -O3 -march=native -mllvm -inline-threshold=325 -fno-math-errno -fomit-frame-pointer

# SAN START
ASAN_FLAGS = -g -O1 -fsanitize=address,undefined,leak -fno-omit-frame-pointer
MSAN_FLAGS = -g -O1 -fsanitize=memory,undefined -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer -fPIE
VALGRIND_FLAGS = -g -O1 -fno-omit-frame-pointer

SAN_CFLAGS = $(ASAN_FLAGS)
SAN_LDFLAGS = -fsanitize=address,undefined
# SAN END

REGALLOC = -Rpass=regalloc -Rpass-missed=regalloc -Rpass-analysis=regalloc
VECTORIZE = -Rpass=loop-vectorize -Rpass-missed=loop-vectorize -Rpass-analysis=loop-vectorize
INLINE = -Rpass-missed=inline -Rpass-analysis=inline
RFLAGS = $(VECTORIZE)


#CFLAGS = -std=c99 $(DEBUG_FLAGS) $(DEFINES) -xc
#CFLAGS = -std=c99 -g -O1 -fsanitize=address,leak,undefined -fno-omit-frame-pointer $(DEFINES) -xc
#CFLAGS = -std=c99 $(OPT) -fstack-usage $(DEFINES) -xc $(STRICT_FLAGS)
CFLAGS = -std=c99 $(SAN_CFLAGS) $(DEFINES) -xc $(STRICT_FLAGS)

#LDFLAGS = -fsanitize=address,leak,undefined
#LDFLAGS = -flto=thin -static
LDFLAGS = $(SAN_LDFLAGS)

INCLUDE = -Iinclude -Iinternal

ALL_SRC := $(shell find crypto net tls utils msvc win32 -name "*.c" 2>/dev/null)

ifeq ($(OS),Windows_NT)
    SRC := $(filter-out %_posix.c,$(ALL_SRC))
else
    SRC := $(filter-out %_win32.c %_msvc.c win32/% msvc/%,$(ALL_SRC))
endif

OBJ := $(patsubst %.c,build/%.o,$(SRC))
OBJ_ASM := $(patsubst %.c,build/asm/%.s,$(SRC))

OBJ_DYN := $(patsubst %.c,build_dyn/%.o,$(SRC))
OBJ_DYN_ASM := $(patsubst %.c,build_dyn/asm/%.s,$(SRC))

/tmp/libcord-remarks/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(RFLAGS) $(INCLUDE) -c $< -o $@

build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDE) -c $< -o $@

build/asm/%.s: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDE) $< -S -masm=intel -fno-asynchronous-unwind-tables -o $@

build_dyn/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INCLUDE) -fPIC -c $< -o $@

asm: $(OBJ_ASM)

lib_static: $(OBJ)
	@mkdir -p lib
	llvm-ar rcs lib/libcord.a $(OBJ)

lib_dyn: $(OBJ_DYN)
	@mkdir -p lib
	$(CC) $(LDFLAGS) -shared -o lib/libcord.so $(OBJ_DYN)

static:
	@bear -- $(MAKE) lib_static

dyn: clean
	@bear -- $(MAKE) lib_dyn

bin/cdiscord: tests/main.c
	@mkdir -p bin
	$(CC) $(CFLAGS) tests/main.c $(INCLUDE) -Llib -lcord -o bin/cdiscord  $(LDFLAGS)

remarks: $(patsubst build/%.o,/tmp/libcord-remarks/%.o,$(OBJ))

bin:
	$(MAKE) clean
	$(MAKE) static
	$(MAKE) bin/cdiscord
#@strip bin/cdiscord

test_on_ci:
	$(MAKE) clean
	$(MAKE) get_donna
	$(MAKE) lib_static
	$(MAKE) -C tests test

test: clean get_donna
	@bear -- $(MAKE) lib_static
	$(MAKE) -C tests test

tester:
	@rustc -C opt-level=3 -C lto=thin -C target-cpu=native -C codegen-units=1 utils/tester/src/main.rs -o bin/tester

get_donna:
	@mkdir -p deps/donna
	@git clone --depth 1 https://github.com/agl/curve25519-donna.git temp_donna
	@cp temp_donna/curve25519-donna.c deps/donna/curve25519_donna.c 2>/dev/null || true
	@rm -rf temp_donna

clean_donna:
	@rm -rf deps/donna/*.c

clean:
	@rm -rf build/*
	@rm -rf build_dyn
	@rm -rf lib/*
	@rm -rf bin/*
	@rm -rf compile_commands.json
	@rm -rf deps/donna/*.o
	@rm -rf /tmp/libcord-remarks/*
	$(MAKE) -C tests clean

# Memchck rules
asan:
	$(MAKE) SAN_CFLAGS='$(ASAN_FLAGS)' SAN_LDFLAGS='-fsanitize=address,undefined' bin

msan:
	$(MAKE) SAN_CFLAGS='$(MSAN_FLAGS)' SAN_LDFLAGS='-fsanitize=memory,undefined -pie' bin

memcheck:
	$(MAKE) clean
	$(MAKE) SAN_CFLAGS='$(VALGRIND_FLAGS)' SAN_LDFLAGS='' bin
	valgrind \
	    --tool=memcheck \
	    --leak-check=full \
	    --show-leak-kinds=all \
	    --track-origins=yes \
	    --error-exitcode=1 \
	    ./bin/cdiscord

.PHONY: bin bin/cdc clean asm test test_on_ci
