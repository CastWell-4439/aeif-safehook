CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

all: aeif/aeif_tracer safehook/safehook_v2

aeif/aeif_tracer: aeif/aeif_tracer.c
	$(CC) $(CFLAGS) -o $@ $<

safehook/safehook_v2: safehook/safehook_v2.c
	$(CC) $(CFLAGS) -o $@ $<

test: all
	python3 tests/run_all.py

install: all
	install -m 0755 safehook/safehook_v2 /usr/local/bin/safehook_v2
	install -m 0755 aeif/aeif_tracer /usr/local/bin/aeif_tracer

clean:
	rm -f aeif/aeif_tracer safehook/safehook_v2

.PHONY: all test install clean
