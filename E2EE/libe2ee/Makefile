# libe2ee — macOS build (static + dynamic), C tests, sanitizer tests, Python interop.
CC      ?= clang
BUILD   := build
WARN    := -Wall -Wextra -Werror
CSTD    := -std=c11
INCS    := -Iinclude -Isrc -Ithird_party/monocypher
CFLAGS  := $(WARN) $(CSTD) -O2 -fvisibility=hidden -fPIC $(INCS)
LDLIBS  := -framework Security
SAN     := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

SRCS    := src/primitives.c src/padme.c src/ratchet.c src/session.c src/serialize.c \
           src/json.c src/dag.c third_party/monocypher/monocypher.c
HDRS    := include/e2ee.h include/e2ee_dag.h src/e2ee_internal.h src/e2ee_json.h \
           third_party/monocypher/monocypher.h
OBJS    := $(patsubst %.c,$(BUILD)/obj/%.o,$(SRCS))
TESTS   := tests/test_e2ee.c

PYTHON  ?= .venv/bin/python3
# DAG interop imports E2EE/dag/dag.py, whose deps (jsonpickle, curl_cffi) live in E2EE/.venv;
# the test stubs them when they are missing, so any python3 works.
DAG_PYTHON ?= $(firstword $(wildcard ../.venv/bin/python3) python3)

.PHONY: all test test-asan test-leaks interop dag-interop venv clean

all: $(BUILD)/libe2ee.a $(BUILD)/libe2ee.dylib

$(BUILD)/obj/%.o: %.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/libe2ee.a: $(OBJS)
	@rm -f $@
	ar rcs $@ $^

$(BUILD)/libe2ee.dylib: $(OBJS)
	$(CC) -dynamiclib -install_name @rpath/libe2ee.dylib -o $@ $^ $(LDLIBS)

$(BUILD)/test_e2ee: $(TESTS) $(BUILD)/libe2ee.a
	$(CC) $(WARN) $(CSTD) -O2 $(INCS) -o $@ $(TESTS) $(BUILD)/libe2ee.a $(LDLIBS)

$(BUILD)/test_dag: tests/test_dag.c $(BUILD)/libe2ee.a
	$(CC) $(WARN) $(CSTD) -O2 $(INCS) -o $@ tests/test_dag.c $(BUILD)/libe2ee.a $(LDLIBS)

test: $(BUILD)/test_e2ee $(BUILD)/test_dag
	./$(BUILD)/test_e2ee
	./$(BUILD)/test_dag

$(BUILD)/test_e2ee_asan: $(TESTS) $(SRCS) $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(WARN) $(CSTD) -O1 -g $(SAN) $(INCS) -o $@ $(TESTS) $(SRCS) $(LDLIBS)

$(BUILD)/test_dag_asan: tests/test_dag.c $(SRCS) $(HDRS)
	@mkdir -p $(BUILD)
	$(CC) $(WARN) $(CSTD) -O1 -g $(SAN) $(INCS) -o $@ tests/test_dag.c $(SRCS) $(LDLIBS)

ASAN_ENV := ASAN_OPTIONS=abort_on_error=1:detect_stack_use_after_return=1 \
            UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

test-asan: $(BUILD)/test_e2ee_asan $(BUILD)/test_dag_asan
	$(ASAN_ENV) ./$(BUILD)/test_e2ee_asan
	$(ASAN_ENV) ./$(BUILD)/test_dag_asan

# LeakSanitizer is unavailable on macOS: use Apple's leaks(1) on the plain test binaries.
test-leaks: $(BUILD)/test_e2ee $(BUILD)/test_dag
	leaks --atExit -- ./$(BUILD)/test_e2ee
	leaks --atExit -- ./$(BUILD)/test_dag

venv: .venv/bin/python3
.venv/bin/python3:
	python3 -m venv .venv
	.venv/bin/pip install --quiet --upgrade pip
	.venv/bin/pip install --quiet --only-binary=cryptography,cffi cryptography

interop: $(BUILD)/libe2ee.dylib venv
	$(PYTHON) tests/interop_test.py

dag-interop: $(BUILD)/libe2ee.dylib
	$(DAG_PYTHON) tests/dag_interop_test.py

clean:
	rm -rf $(BUILD)
