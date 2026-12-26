CC      := gcc
CFLAGS  := -std=c11 -O2 -Wall -Wextra -Werror
LIBOBJS := ntt.o rlwe.o puf_state.o wc_tag.o rate_limit.o
TARGETS := rlwe-puf-bench gateway sensor attacker test_attacks

.PHONY: all clean run test

all: $(TARGETS)

rlwe-puf-bench: main.o $(LIBOBJS)
	$(CC) $(CFLAGS) -o $@ $^

gateway: gateway.o $(LIBOBJS)
	$(CC) $(CFLAGS) -o $@ $^

sensor: sensor.o $(LIBOBJS)
	$(CC) $(CFLAGS) -o $@ $^

attacker: attacker.o
	$(CC) $(CFLAGS) -o $@ $^

test_attacks: tests/test_attacks.c $(LIBOBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c params.h net_proto.h
	$(CC) $(CFLAGS) -c $< -o $@

run: rlwe-puf-bench
	./rlwe-puf-bench

test: test_attacks
	./test_attacks

clean:
	rm -f *.o $(TARGETS)
