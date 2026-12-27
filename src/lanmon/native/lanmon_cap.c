/*
 * lanmon-cap: Micro-worker privilegiado mínimo (CAP_NET_RAW) para LAN Monitor.
 *
 * Seguridad:
 *  - Activa PR_SET_NO_NEW_PRIVS antes de abrir sockets.
 *  - Abre un único socket AF_PACKET ligado exclusivamente a la interfaz indicada.
 *  - Purga TODAS las capabilities (CAP_NET_RAW incluida) inmediatamente después de bind().
 *  - No parsea protocolos complejos; solo reenvía tramas Ethernet brutas por pipe.
 *  - Por stdin solo acepta tramas ARP Ethernet válidas (EtherType 0x0806, 42-64 bytes).
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/capability.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif

static int drop_all_caps(void) {
    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof(hdr));
    memset(data, 0, sizeof(data));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    return (int)syscall(SYS_capset, &hdr, data);
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, p + off, len - off);
        if (n == 0) return 1; /* EOF */
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int is_valid_arp_probe_frame(const uint8_t *frame, uint32_t len) {
    if (len < 42 || len > 64) return 0;
    /* EtherType ARP = 0x0806 */
    if (frame[12] != 0x08 || frame[13] != 0x06) return 0;
    /* Hardware type Ethernet (0x0001), Protocol IPv4 (0x0800), Opcode request (0x0001) */
    if (frame[14] != 0x00 || frame[15] != 0x01) return 0;
    if (frame[16] != 0x08 || frame[17] != 0x00) return 0;
    if (frame[20] != 0x00 || frame[21] != 0x01) return 0;
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 2 || argv[1][0] == '\0' || strlen(argv[1]) >= IFNAMSIZ) {
        fprintf(stderr, "Uso: %s <interfaz>\n", argc > 0 ? argv[0] : "lanmon-cap");
        return 2;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        return 1;
    }

    unsigned int ifindex = if_nametoindex(argv[1]);
    if (ifindex == 0) {
        fprintf(stderr, "Interfaz no encontrada: %s\n", argv[1]);
        return 3;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        perror("socket(AF_PACKET)");
        return 4;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)ifindex;
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) != 0) {
        perror("bind(AF_PACKET)");
        close(sock);
        return 5;
    }

    /* Socket ya abierto y ligado: purgar TODAS las capabilities del proceso */
    if (drop_all_caps() != 0) {
        perror("capset(0)");
        close(sock);
        return 6;
    }

    uint8_t pkt_buf[65536];
    struct pollfd fds[2];
    fds[0].fd = sock;
    fds[0].events = POLLIN;
    fds[1].fd = STDIN_FILENO;
    fds[1].events = POLLIN;

    while (1) {
        int pr = poll(fds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (fds[0].revents & POLLIN) {
            ssize_t rlen = recv(sock, pkt_buf, sizeof(pkt_buf), 0);
            if (rlen > 0) {
                uint32_t net_len = htonl((uint32_t)rlen);
                if (write_exact(STDOUT_FILENO, &net_len, sizeof(net_len)) != 0) break;
                if (write_exact(STDOUT_FILENO, pkt_buf, (size_t)rlen) != 0) break;
            }
        }

        if (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            break;
        }

        if (fds[1].revents & POLLIN) {
            uint32_t net_len = 0;
            int rc = read_exact(STDIN_FILENO, &net_len, sizeof(net_len));
            if (rc != 0) break;
            uint32_t frame_len = ntohl(net_len);
            if (frame_len > 64) {
                /* Descartar longitudes inválidas cerrando sesión */
                break;
            }
            uint8_t tx_buf[64];
            if (read_exact(STDIN_FILENO, tx_buf, frame_len) != 0) break;
            if (is_valid_arp_probe_frame(tx_buf, frame_len)) {
                (void)send(sock, tx_buf, frame_len, 0);
            }
        }
    }

    close(sock);
    return 0;
}
