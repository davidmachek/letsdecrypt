CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
PREFIX ?= /usr/local

letsdecrypt: $(wildcard src/*.c) src/ld.h
	$(CC) $(CFLAGS) $(LDFLAGS) -std=gnu11 -o $@ $(wildcard src/*.c) -lgmp -lm

test: letsdecrypt
	sh tests/run.sh

install: letsdecrypt
	install -Dm755 letsdecrypt $(DESTDIR)$(PREFIX)/bin/letsdecrypt

clean:
	rm -f letsdecrypt

.PHONY: test install clean
