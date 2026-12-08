CC ?= cc
CPPFLAGS ?= -Iinclude
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic
LDFLAGS ?=
LDLIBS ?= -lnoise -lsodium

TARGET := orbic_host
SOURCES := orbic_host.c packet_tunnel.c

.PHONY: all clean
all: $(TARGET)

$(TARGET): $(SOURCES) include/packet_tunnel.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

clean:
	rm -f $(TARGET) *.o
