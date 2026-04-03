CC = gcc
CFLAGS = -g -Wall -fPIC

all: libmemtracker.so leaky_app

libmemtracker.so: mem_tracker.c
	$(CC) -shared $(CFLAGS) -o $@ $< -ldl

leaky_app: leaky_app.c
	$(CC) -g -Wall -o $@ $<

clean:
	rm -f libmemtracker.so leaky_app

.PHONY: all clean
