#define _POSIX_C_SOURCE 200809L
#include "diagnostics_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <sodium.h>

#define DIAG_IP "192.168.1.1"
#define DIAG_PORT 4440
#define LOG_PATH "/data/securetether/host.log"
#define DIAG_MAX_BYTES (1024 * 1024)

static unsigned char auth_token[32];

static int read_full(int fd, unsigned char *p, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = recv(fd, p + done, n - done, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const unsigned char *p, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t r = send(fd, p + done, n - done, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static void serve_one(int client) {
    unsigned char magic[8], nonce[32], proof[32], expected[32];
    static const unsigned char request[8] = {'O','S','T','L','O','G','1','\n'};
    if (read_full(client, magic, sizeof(magic)) != 0 ||
        sodium_memcmp(magic, request, sizeof(magic)) != 0) return;
    randombytes_buf(nonce, sizeof(nonce));
    if (write_full(client, nonce, sizeof(nonce)) != 0) return;
    if (read_full(client, proof, sizeof(proof)) != 0) return;
    crypto_auth_hmacsha256(expected, nonce, sizeof(nonce), auth_token);
    if (sodium_memcmp(proof, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "[DIAG] Rejected unauthenticated log request\n");
        fflush(stderr);
        sodium_memzero(expected, sizeof(expected));
        return;
    }
    sodium_memzero(expected, sizeof(expected));
    fprintf(stderr, "[DIAG] Authenticated Android log retrieval\n");
    fflush(stderr);

    FILE *f = fopen(LOG_PATH, "rb");
    if (!f) {
        const char *msg = "Orbic host log file is not available yet.\n";
        (void)write_full(client, (const unsigned char *)msg, strlen(msg));
        return;
    }
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        if (size > (long)DIAG_MAX_BYTES)
            (void)fseek(f, size - (long)DIAG_MAX_BYTES, SEEK_SET);
        else
            (void)fseek(f, 0, SEEK_SET);
    } else {
        rewind(f);
    }
    unsigned char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (write_full(client, buf, n) != 0) break;
    }
    fclose(f);
}

static void *diag_thread(void *unused) {
    (void)unused;
    int server = socket(AF_INET, SOCK_STREAM, 0);
    if (server < 0) return NULL;
    int one = 1;
    (void)setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DIAG_PORT);
    if (inet_pton(AF_INET, DIAG_IP, &addr.sin_addr) != 1 ||
        bind(server, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(server, 3) != 0) {
        fprintf(stderr, "[DIAG] Could not start diagnostics listener on %s:%d: %s\n",
                DIAG_IP, DIAG_PORT, strerror(errno));
        fflush(stderr);
        close(server);
        return NULL;
    }
    fprintf(stderr, "[DIAG] Authenticated log service listening on %s:%d\n",
            DIAG_IP, DIAG_PORT);
    fflush(stderr);
    for (;;) {
        int client = accept(server, NULL, NULL);
        if (client < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = {8, 0};
        (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        serve_one(client);
        close(client);
    }
    close(server);
    return NULL;
}

int diagnostics_server_start(const unsigned char token[32]) {
    pthread_t thread;
    memcpy(auth_token, token, sizeof(auth_token));
    if (pthread_create(&thread, NULL, diag_thread, NULL) != 0)
        return -1;
    (void)pthread_detach(thread);
    return 0;
}
