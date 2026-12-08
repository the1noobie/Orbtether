
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>

#include <arpa/inet.h>

#include <noise/protocol/cipherstate.h>
#include <noise/protocol/util.h>

#include "include/packet_tunnel.h"

#define MAX_FRAME 4096
#define MAX_PACKET (MAX_FRAME - 16)

static int read_exact(int fd, uint8_t *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = recv(fd, buf + done, len - done, 0);

        if (n == 0)
            return 1;

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }

        done += (size_t)n;
    }

    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = send(
            fd, buf + done, len - done, MSG_NOSIGNAL);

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

static int send_frame(
    int socket_fd,
    const uint8_t *data,
    size_t length)
{
    uint32_t net_length;

    if (length == 0 || length > MAX_FRAME)
        return -1;

    net_length = htonl((uint32_t)length);

    if (write_exact(
            socket_fd,
            (const uint8_t *)&net_length,
            sizeof(net_length)) != 0)
        return -1;

    return write_exact(socket_fd, data, length);
}

static int receive_frame(
    int socket_fd,
    uint8_t *data,
    size_t *length)
{
    uint32_t net_length;
    uint32_t frame_length;
    int result;

    result = read_exact(
        socket_fd,
        (uint8_t *)&net_length,
        sizeof(net_length));

    if (result != 0)
        return result;

    frame_length = ntohl(net_length);

    if (frame_length == 0 || frame_length > MAX_FRAME)
        return -1;

    result = read_exact(socket_fd, data, frame_length);

    if (result != 0)
        return result;

    *length = frame_length;
    return 0;
}

static int send_packet(
    int socket_fd,
    NoiseCipherState *cipher,
    const uint8_t *packet,
    size_t packet_length)
{
    uint8_t buffer[MAX_FRAME];
    NoiseBuffer msg;
    size_t mac_length;
    int result;

    if (packet_length == 0 || packet_length > MAX_PACKET)
        return -1;

    mac_length = noise_cipherstate_get_mac_length(cipher);

    if (packet_length + mac_length > sizeof(buffer))
        return -1;

    memcpy(buffer, packet, packet_length);

    noise_buffer_init(msg);

    noise_buffer_set_inout(
        msg,
        buffer,
        packet_length,
        sizeof(buffer));

    result = noise_cipherstate_encrypt(cipher, &msg);

    if (result != 0) {
        fprintf(stderr, "Packet encryption failed\n");
        return -1;
    }

    return send_frame(socket_fd, buffer, msg.size);
}

static int receive_packet(
    int socket_fd,
    int tun_fd,
    NoiseCipherState *cipher)
{
    uint8_t buffer[MAX_FRAME];
    size_t frame_length = 0;
    NoiseBuffer msg;
    int result;
    ssize_t written;

    result = receive_frame(
        socket_fd, buffer, &frame_length);

    if (result != 0)
        return result;

    noise_buffer_init(msg);

    noise_buffer_set_inout(
        msg,
        buffer,
        frame_length,
        frame_length);

    result = noise_cipherstate_decrypt(cipher, &msg);

    if (result != 0) {
        fprintf(stderr, "Packet authentication failed\n");
        return -1;
    }

    if (msg.size == 0 || msg.size > MAX_PACKET)
        return -1;

    do {
        written = write(tun_fd, buffer, msg.size);
    } while (written < 0 && errno == EINTR);

    if (written != (ssize_t)msg.size) {
        fprintf(stderr, "TUN packet write failed: %s\n",
                strerror(errno));
        return -1;
    }

    return 0;
}

int packet_tunnel_run(
    int tun_fd,
    int socket_fd,
    NoiseCipherState *send_cipher,
    NoiseCipherState *recv_cipher)
{
    uint8_t packet[MAX_PACKET];
    fd_set read_set;
    int max_fd;
    int result;
    ssize_t packet_length;

    if (tun_fd < 0 ||
        socket_fd < 0 ||
        send_cipher == NULL ||
        recv_cipher == NULL) {
        fprintf(stderr, "Invalid packet tunnel arguments\n");
        return -1;
    }

    max_fd = tun_fd > socket_fd ? tun_fd : socket_fd;

    fprintf(stderr,
            "SecureTether: Encrypted packet transport started\n");

    for (;;) {
        FD_ZERO(&read_set);
        FD_SET(tun_fd, &read_set);
        FD_SET(socket_fd, &read_set);

        result = select(
            max_fd + 1,
            &read_set,
            NULL,
            NULL,
            NULL);

        if (result < 0) {
            if (errno == EINTR)
                continue;

            fprintf(stderr,
                    "Packet tunnel polling failed: %s\n",
                    strerror(errno));
            return -1;
        }

        if (FD_ISSET(tun_fd, &read_set)) {
            do {
                packet_length = read(
                    tun_fd,
                    packet,
                    sizeof(packet));
            } while (packet_length < 0 && errno == EINTR);

            if (packet_length <= 0) {
                fprintf(stderr, "TUN interface disconnected\n");
                return -1;
            }

            if (send_packet(
                    socket_fd,
                    send_cipher,
                    packet,
                    (size_t)packet_length) != 0) {
                fprintf(stderr, "Packet transport send failed\n");
                return -1;
            }
        }

        if (FD_ISSET(socket_fd, &read_set)) {
            result = receive_packet(
                socket_fd,
                tun_fd,
                recv_cipher);

            if (result == 1) {
                fprintf(stderr,
                        "Android client disconnected cleanly\n");
                return 0;
            }

            if (result != 0) {
                fprintf(stderr,
                        "Encrypted packet receive failed\n");
                return -1;
            }
        }
    }
}

