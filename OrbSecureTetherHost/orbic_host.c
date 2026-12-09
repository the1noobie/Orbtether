
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include <linux/if.h>
#include <linux/if_tun.h>

#include <sodium.h>

#include <noise/protocol.h>
#include <noise/protocol/handshakestate.h>
#include <noise/protocol/cipherstate.h>
#include <noise/protocol/util.h>

#include "include/packet_tunnel.h"
#include "include/diagnostics_server.h"

#define HOST_IP       "192.168.1.1"
#define HOST_PORT     4438
#define TUN_NAME      "tun0"
#define TUN_ADDRESS   "10.77.0.1"
#define TUN_NETMASK   "255.255.255.252"
#define TUN_MTU       1400

#define KEY_SIZE      32
#define MAX_FRAME     4096
#define PASS_PATH     "/data/securetether/passphrase"

static volatile sig_atomic_t running = 1;
static unsigned char diagnostics_token[crypto_hash_sha256_BYTES];

static const unsigned char kdf_salt[crypto_pwhash_SALTBYTES] = {
    'S','e','c','u','r','e','T','e','t','h','e','r','1','v','0','1'
};

static void logmsg(const char *level, const char *message)
{
    time_t now = time(NULL);
    fprintf(stderr, "[%ld] [%s] %s\n", (long)now, level, message);
    fflush(stderr);
}

static void stop_handler(int sig)
{
    (void)sig;
    running = 0;
}

static int read_passphrase(char passphrase[256], size_t *pass_len)
{
    int fd;
    struct stat st;
    ssize_t n;
    size_t len;
    char extra;

#ifdef O_NOFOLLOW
    fd = open(PASS_PATH, O_RDONLY | O_NOFOLLOW);
#else
    fd = open(PASS_PATH, O_RDONLY);
#endif

    if (fd < 0) {
        logmsg("ERROR", "Cannot open protected passphrase file");
        return -1;
    }

    if (fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) ||
        st.st_uid != 0 ||
        (st.st_mode & 0777) != 0600) {
        close(fd);
        logmsg("ERROR", "Passphrase file ownership or permissions are invalid");
        return -1;
    }

    memset(passphrase, 0, 256);
    n = read(fd, passphrase, 255);

    if (n <= 0) {
        close(fd);
        logmsg("ERROR", "Passphrase file is empty or unreadable");
        return -1;
    }

    if (read(fd, &extra, 1) != 0) {
        close(fd);
        sodium_memzero(passphrase, 256);
        logmsg("ERROR", "Passphrase file is too large");
        return -1;
    }

    close(fd);

    len = strcspn(passphrase, "\r\n");
    passphrase[len] = '\0';

    if (len < 20) {
        sodium_memzero(passphrase, 256);
        logmsg("ERROR", "Passphrase must contain at least 20 characters");
        return -1;
    }

    *pass_len = len;
    return 0;
}

static int derive_key(uint8_t key[KEY_SIZE])
{
    char passphrase[256];
    size_t pass_len = 0;
    int result = -1;

    if (read_passphrase(passphrase, &pass_len) != 0)
        return -1;

    if (crypto_pwhash(
            key,
            KEY_SIZE,
            passphrase,
            (unsigned long long)pass_len,
            kdf_salt,
            3,
            (size_t)8 * 1024 * 1024,
            crypto_pwhash_ALG_ARGON2ID13) != 0) {
        logmsg("ERROR", "Argon2id key derivation failed");
        goto cleanup;
    }

    crypto_hash_sha256(diagnostics_token, (const unsigned char *)passphrase, (unsigned long long)pass_len);
    logmsg("INFO", "Host encryption key derived");
    result = 0;

cleanup:
    sodium_memzero(passphrase, sizeof(passphrase));
    return result;
}

static int read_exact(int fd, uint8_t *buffer, size_t length)
{
    size_t done = 0;

    while (done < length) {
        ssize_t n = recv(fd, buffer + done, length - done, 0);

        if (n == 0)
            return -1;

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }

        done += (size_t)n;
    }

    return 0;
}

static int write_exact(int fd, const uint8_t *buffer, size_t length)
{
    size_t done = 0;

    while (done < length) {
        ssize_t n = send(fd, buffer + done, length - done, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }

        if (n == 0)
            return -1;

        done += (size_t)n;
    }

    return 0;
}

static int send_frame(int fd, const uint8_t *data, size_t length)
{
    uint32_t net_length;

    if (length == 0 || length > MAX_FRAME)
        return -1;

    net_length = htonl((uint32_t)length);

    if (write_exact(fd, (uint8_t *)&net_length, 4) != 0)
        return -1;

    return write_exact(fd, data, length);
}

static int receive_frame(int fd, uint8_t *data, size_t *length)
{
    uint32_t net_length;
    uint32_t size;

    if (read_exact(fd, (uint8_t *)&net_length, 4) != 0)
        return -1;

    size = ntohl(net_length);

    if (size == 0 || size > MAX_FRAME)
        return -1;

    if (read_exact(fd, data, size) != 0)
        return -1;

    *length = size;
    return 0;
}

static int noise_handshake(
    int fd,
    const uint8_t key[KEY_SIZE],
    NoiseCipherState **send_cipher,
    NoiseCipherState **recv_cipher)
{
    NoiseHandshakeState *state = NULL;
    uint8_t buffer[MAX_FRAME];
    size_t length;
    NoiseBuffer message;
    int action;
    int err;
    unsigned int steps = 0;
    const char *stage = "initialization";

    *send_cipher = NULL;
    *recv_cipher = NULL;

    stage = "creating Noise responder";
    err = noise_handshakestate_new_by_name(
        &state,
        "Noise_NNpsk0_25519_ChaChaPoly_SHA256",
        NOISE_ROLE_RESPONDER);

    if (err != 0) {
        logmsg("ERROR", "Cannot create Noise responder");
        return -1;
    }

    stage = "installing pre-shared key";
    err = noise_handshakestate_set_pre_shared_key(state, key, KEY_SIZE);
    if (err != 0)
        goto fail;

    stage = "starting Noise handshake";
    err = noise_handshakestate_start(state);
    if (err != 0)
        goto fail;

    while (steps++ < 8) {
        action = noise_handshakestate_get_action(state);

        if (action == NOISE_ACTION_WRITE_MESSAGE) {
            stage = "writing handshake message";
            noise_buffer_init(message);
            noise_buffer_set_output(message, buffer, sizeof(buffer));

            err = noise_handshakestate_write_message(
                state, &message, NULL);

            if (err != 0 || message.size == 0)
                goto fail;

            if (send_frame(fd, buffer, message.size) != 0)
                goto fail;

        } else if (action == NOISE_ACTION_READ_MESSAGE) {
            stage = "waiting for Android handshake message";
            if (receive_frame(fd, buffer, &length) != 0)
                goto fail;

            noise_buffer_init(message);
            noise_buffer_set_input(message, buffer, length);

            err = noise_handshakestate_read_message(
                state, &message, NULL);

            if (err != 0)
                goto fail;

        } else if (action == NOISE_ACTION_SPLIT) {
            stage = "splitting Noise cipher states";
            err = noise_handshakestate_split(
                state, send_cipher, recv_cipher);

            if (err != 0)
                goto fail;

            noise_handshakestate_free(state);
            logmsg("INFO", "Noise handshake completed");
            return 0;

        } else {
            goto fail;
        }
    }

fail:
    if (state)
        noise_handshakestate_free(state);

    if (*send_cipher) {
        noise_cipherstate_free(*send_cipher);
        *send_cipher = NULL;
    }

    if (*recv_cipher) {
        noise_cipherstate_free(*recv_cipher);
        *recv_cipher = NULL;
    }

    {
        char detail[192];
        snprintf(detail, sizeof(detail),
                 "Noise handshake failed at %s (Noise error=%d, errno=%d: %s)",
                 stage, err, errno, strerror(errno));
        logmsg("ERROR", detail);
    }
    return -1;
}

static int set_interface_address(
    int control_fd,
    const char *name,
    unsigned long request,
    const char *address)
{
    struct ifreq ifr;
    struct sockaddr_in sin;

    memset(&ifr, 0, sizeof(ifr));
    memset(&sin, 0, sizeof(sin));

    strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);

    sin.sin_family = AF_INET;

    if (inet_pton(AF_INET, address, &sin.sin_addr) != 1)
        return -1;

    memcpy(&ifr.ifr_addr, &sin, sizeof(sin));

    return ioctl(control_fd, request, &ifr);
}

static int setup_tun(void)
{
    int tun_fd;
    int control_fd;
    struct ifreq ifr;
    struct ifreq flags;

    tun_fd = open("/dev/net/tun", O_RDWR);

    if (tun_fd < 0) {
        logmsg("ERROR", "Cannot open /dev/net/tun");
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));

    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, TUN_NAME, IFNAMSIZ - 1);

    if (ioctl(tun_fd, TUNSETIFF, &ifr) < 0) {
        logmsg("ERROR", "Cannot create TUN interface");
        close(tun_fd);
        return -1;
    }

    control_fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (control_fd < 0) {
        close(tun_fd);
        return -1;
    }

    if (set_interface_address(
            control_fd, ifr.ifr_name, SIOCSIFADDR, TUN_ADDRESS) != 0 ||
        set_interface_address(
            control_fd, ifr.ifr_name, SIOCSIFNETMASK, TUN_NETMASK) != 0) {
        logmsg("ERROR", "Cannot assign TUN IPv4 address");
        close(control_fd);
        close(tun_fd);
        return -1;
    }

    memset(&flags, 0, sizeof(flags));
    strncpy(flags.ifr_name, ifr.ifr_name, IFNAMSIZ - 1);

    if (ioctl(control_fd, SIOCGIFFLAGS, &flags) != 0) {
        close(control_fd);
        close(tun_fd);
        return -1;
    }

    flags.ifr_flags |= IFF_UP;

    if (ioctl(control_fd, SIOCSIFFLAGS, &flags) != 0) {
        close(control_fd);
        close(tun_fd);
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, TUN_NAME, IFNAMSIZ - 1);
    ifr.ifr_mtu = TUN_MTU;

    if (ioctl(control_fd, SIOCSIFMTU, &ifr) != 0) {
        logmsg("ERROR", "Cannot set TUN MTU");
        close(control_fd);
        close(tun_fd);
        return -1;
    }

    close(control_fd);

    logmsg("INFO", "TUN interface configured");
    return tun_fd;
}

static void close_ciphers(
    NoiseCipherState *send_cipher,
    NoiseCipherState *recv_cipher)
{
    if (send_cipher)
        noise_cipherstate_free(send_cipher);

    if (recv_cipher)
        noise_cipherstate_free(recv_cipher);
}

static void handle_client(int client_fd, const uint8_t key[KEY_SIZE])
{
    int tun_fd = -1;
    NoiseCipherState *send_cipher = NULL;
    NoiseCipherState *recv_cipher = NULL;
    struct timeval timeout;
    int one = 1;

    timeout.tv_sec = 15;
    timeout.tv_usec = 0;

    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(client_fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));

    setsockopt(
        client_fd, SOL_SOCKET, SO_RCVTIMEO,
        &timeout, sizeof(timeout));

    setsockopt(
        client_fd, SOL_SOCKET, SO_SNDTIMEO,
        &timeout, sizeof(timeout));

    logmsg("INFO", "Android client accepted; beginning Noise handshake");

    if (noise_handshake(
            client_fd, key, &send_cipher, &recv_cipher) != 0)
        goto cleanup;

    tun_fd = setup_tun();

    if (tun_fd < 0)
        goto cleanup;

    logmsg("INFO", "Starting encrypted packet tunnel");

    packet_tunnel_run(
        tun_fd, client_fd, send_cipher, recv_cipher);

cleanup:
    if (tun_fd >= 0)
        close(tun_fd);

    close_ciphers(send_cipher, recv_cipher);

    logmsg("INFO", "Client tunnel session ended");
}

static int run_server(const uint8_t key[KEY_SIZE])
{
    int server_fd;
    int client_fd;
    int opt = 1;
    struct sockaddr_in address;

    server_fd = socket(AF_INET, SOCK_STREAM, 0);

    if (server_fd < 0) {
        logmsg("ERROR", "Cannot create server socket");
        return -1;
    }

    setsockopt(
        server_fd, SOL_SOCKET, SO_REUSEADDR,
        &opt, sizeof(opt));

    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;
    address.sin_port = htons(HOST_PORT);

    if (inet_pton(AF_INET, HOST_IP, &address.sin_addr) != 1) {
        close(server_fd);
        return -1;
    }

    if (bind(
            server_fd,
            (struct sockaddr *)&address,
            sizeof(address)) != 0) {
        logmsg("ERROR", "Cannot bind to 192.168.1.1:4438");
        close(server_fd);
        return -1;
    }

    if (listen(server_fd, 2) != 0) {
        logmsg("ERROR", "Cannot listen on port 4438");
        close(server_fd);
        return -1;
    }

    logmsg("INFO", "SecureTether host listening on port 4438");

    while (running) {
        client_fd = accept(server_fd, NULL, NULL);

        if (client_fd < 0) {
            if (errno == EINTR)
                continue;

            if (!running)
                break;

            logmsg("ERROR", "Client accept failed");
            continue;
        }

        handle_client(client_fd, key);
        close(client_fd);
    }

    close(server_fd);
    return 0;
}

int main(void)
{
    uint8_t key[KEY_SIZE];
    int result;

    signal(SIGINT, stop_handler);
    signal(SIGTERM, stop_handler);

    if (sodium_init() < 0) {
        logmsg("ERROR", "libsodium initialization failed");
        return 1;
    }

    if (derive_key(key) != 0)
        return 1;

    if (diagnostics_server_start(diagnostics_token) != 0)
        logmsg("ERROR", "Could not start authenticated diagnostics service");
    else
        logmsg("INFO", "Authenticated diagnostics service initialized");

    result = run_server(key);

    sodium_memzero(key, sizeof(key));
    sodium_memzero(diagnostics_token, sizeof(diagnostics_token));

    return result == 0 ? 0 : 1;
}

