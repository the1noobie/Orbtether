
#ifndef SECURETETHER_PACKET_TUNNEL_H
#define SECURETETHER_PACKET_TUNNEL_H

#include <noise/protocol/cipherstate.h>

/*
 * Runs the bidirectional encrypted packet tunnel.
 *
 * tun_fd:
 *     Orbic TUN interface file descriptor.
 *
 * socket_fd:
 *     Connected TCP socket to the Android client.
 *
 * send_cipher:
 *     Noise transport cipher used to encrypt packets
 *     sent from Orbic to Android.
 *
 * recv_cipher:
 *     Noise transport cipher used to decrypt packets
 *     received from Android.
 *
 * Returns:
 *      0  = clean shutdown
 *     -1  = tunnel error
 */

int packet_tunnel_run(
    int tun_fd,
    int socket_fd,
    NoiseCipherState *send_cipher,
    NoiseCipherState *recv_cipher
);

#endif

