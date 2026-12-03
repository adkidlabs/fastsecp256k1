UNAME := $(shell uname)
ARCH := $(shell uname -m)
ifeq ($(UNAME), Darwin)
  CC = clang
  ifeq ($(ARCH), arm64)
    ARCH_FLAGS = -march=armv8.4-a -mtune=apple-m1
  else
    ARCH_FLAGS = -march=x86-64 -mtune=generic
  endif
  LDFLAGS += -framework Security
  LIB_SO = libfastk1.dylib
else
  CC = gcc
  ifneq (,$(filter $(ARCH),arm64 aarch64))
    ARCH_FLAGS =
  else
    ARCH_FLAGS = -march=x86-64 -mtune=generic
  endif
  LIB_SO = libfastk1.so
endif

CFLAGS = -O3 $(ARCH_FLAGS) -flto -funroll-loops -Wall -Wextra -Werror
CFLAGS += -Iinclude -Isrc -fPIC
LDFLAGS += -lm -lpthread -flto

SRC = src/field.c src/group.c src/scalar.c src/ecmult.c src/walker.c src/address.c src/keccak.c src/sha256.c src/bindings.c
HDR = include/fastk1.h include/field.h include/group.h include/scalar.h include/ecmult.h include/walker.h include/address.h include/sha256.h include/keccak.h include/bindings.h
OBJ = $(SRC:.c=.o)

LIB_A = libfastk1.a

TEST_BINS = tests/test_field tests/test_group tests/test_ecmult tests/test_walker tests/test_address

BENCH_BINS = bench/bench_walker bench/bench_mt bench/bench_address bench/bench_scaling

.PHONY: all clean test bench

all: $(LIB_A) $(LIB_SO) $(TEST_BINS)
	cp $(LIB_SO) python/fastk1/$(LIB_SO)

bench: $(BENCH_BINS)

$(LIB_A): $(OBJ)
	ar rcs $@ $^

$(LIB_SO): $(OBJ)
	$(CC) -shared -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c $(HDR)
	$(CC) $(CFLAGS) -c -o $@ $<

tests/test_field: tests/test_field.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

tests/test_group: tests/test_group.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

tests/test_ecmult: tests/test_ecmult.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

tests/test_walker: tests/test_walker.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

tests/test_address: tests/test_address.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

bench/bench_walker: bench/bench_walker.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

bench/bench_mt: bench/bench_mt.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

bench/bench_address: bench/bench_address.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

bench/bench_scaling: bench/bench_scaling.c $(LIB_A)
	$(CC) $(CFLAGS) -o $@ $< $(LIB_A) $(LDFLAGS)

test: all
	tests/test_field && tests/test_group && tests/test_ecmult && tests/test_walker && tests/test_address

clean:
	rm -f $(OBJ) $(LIB_A) $(LIB_SO) $(TEST_BINS) $(BENCH_BINS)
