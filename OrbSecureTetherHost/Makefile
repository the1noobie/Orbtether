CC ?= cc
CPPFLAGS ?= -Iinclude
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic
LDFLAGS ?=
LDLIBS ?= -lnoise -lsodium -pthread

TARGET := orbic_host
SOURCES := orbic_host.c packet_tunnel.c diagnostics_server.c

.PHONY: all clean
all: $(TARGET)

$(TARGET): $(SOURCES) include/packet_tunnel.h include/diagnostics_server.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

clean:
	rm -f $(TARGET) *.o
