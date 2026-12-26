CC ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
CPPFLAGS ?= -D_POSIX_C_SOURCE=200809L
RUNNER := runtests
SRC := $(wildcard src/*.c)
BIN := ikeprobe

check: $(BIN) $(RUNNER)
	./$(RUNNER)

$(RUNNER): $(SRC) $(wildcard tests/*.c)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Isrc -o $(RUNNER) $(wildcard tests/*.c) $(filter-out src/main.c,$(SRC))

$(BIN): $(SRC)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $(BIN) $(SRC)

clean:
	rm -f $(BIN) $(RUNNER)

.PHONY: check clean
