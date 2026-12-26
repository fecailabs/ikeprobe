#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "probe.h"

static const uint8_t vidRfc3947[] = {0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f};
static const uint8_t vidNatt02[] = {0xcd, 0x60, 0x46, 0x43, 0x35, 0xdf, 0x21, 0xf8, 0x7c, 0xfd, 0xb2, 0xfc, 0x68, 0xb6, 0xa4, 0x48};
static const uint8_t vidNatt02Newline[] = {0x90, 0xcb, 0x80, 0x91, 0x3e, 0xbb, 0x69, 0x6e, 0x08, 0x63, 0x81, 0xb5, 0xec, 0x42, 0x7b, 0x1f};
static const uint8_t vidNatt03[] = {0x7d, 0x94, 0x19, 0xa6, 0x53, 0x10, 0xca, 0x6f, 0x2c, 0x17, 0x9d, 0x92, 0x15, 0x52, 0x9d, 0x56};
static const uint8_t vidNatt08[] = {0x8f, 0x8d, 0x83, 0x82, 0x6d, 0x24, 0x6b, 0x6f, 0xc7, 0xa8, 0xa6, 0xa4, 0x28, 0xc1, 0x1d, 0xe8};
static const uint8_t vidWindowsOakley[] = {0x1e, 0x2b, 0x51, 0x69, 0x05, 0x99, 0x1c, 0x7d, 0x7c, 0x96, 0xfc, 0xbf, 0xb5, 0x87, 0xe4, 0x61};
static const uint8_t vidCiscoUnity[] = {0x12, 0xf5, 0xf2, 0x8c, 0x45, 0x71, 0x68, 0xa9, 0x70, 0x2d, 0x9f, 0xe2, 0x74, 0xcc, 0x01, 0x00};
static const uint8_t vidCiscoConcentrator[] = {0x1f, 0x07, 0xf7, 0x0e, 0xaa, 0x65, 0x14, 0xd3, 0xb0, 0xfa, 0x96, 0x54, 0x2a};
static const uint8_t vidCheckpoint[] = {0xf4, 0xed, 0x19, 0xe0, 0xc1, 0x14, 0xeb, 0x51, 0x6f, 0xaa, 0xc0, 0x0e, 0xe3, 0x7d, 0xaf, 0x28, 0x07, 0xb4, 0x38, 0x1f};
static const uint8_t vidNortelContivity[] = {0x42, 0x4e, 0x45, 0x53, 0x00, 0x00, 0x00};
static const uint8_t vidStrongswan[] = {0x88, 0x2f, 0xe5, 0x6d, 0x6f, 0xd2, 0x0d, 0xbc, 0x22, 0x51, 0x61, 0x3b, 0x2e, 0xbe, 0x5b, 0xeb};
static const uint8_t vidFragmentation[] = {0x40, 0x48, 0xb7, 0xd5, 0x6e, 0xbc, 0xe8, 0x85, 0x25, 0xe7, 0xde, 0x7f, 0x00, 0xd6, 0xc2, 0xd3};
static const uint8_t vidDpd[] = {0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00};
static const uint8_t vidSwanFamily[] = {0x4f, 0x45, 0x4e};

static const struct vendorSignature vendorTable[] = {
    {"RFC 3947 NAT traversal", vidRfc3947, sizeof vidRfc3947},
    {"NAT traversal draft 02", vidNatt02, sizeof vidNatt02},
    {"NAT traversal draft 02 newline", vidNatt02Newline, sizeof vidNatt02Newline},
    {"NAT traversal draft 03", vidNatt03, sizeof vidNatt03},
    {"NAT traversal draft 08", vidNatt08, sizeof vidNatt08},
    {"Microsoft Windows Oakley", vidWindowsOakley, sizeof vidWindowsOakley},
    {"Cisco Unity", vidCiscoUnity, sizeof vidCiscoUnity},
    {"Cisco VPN Concentrator", vidCiscoConcentrator, sizeof vidCiscoConcentrator},
    {"CheckPoint Firewall-1", vidCheckpoint, sizeof vidCheckpoint},
    {"Nortel Contivity", vidNortelContivity, sizeof vidNortelContivity},
    {"strongSwan", vidStrongswan, sizeof vidStrongswan},
    {"IKE fragmentation", vidFragmentation, sizeof vidFragmentation},
    {"Dead peer detection", vidDpd, sizeof vidDpd},
    {"FreeS/WAN OpenSWAN Libreswan", vidSwanFamily, sizeof vidSwanFamily},
    {NULL, NULL, 0}
};

const struct vendorSignature *probeVendorTable(size_t *count)
{
    size_t total = 0;
    while (vendorTable[total].name != NULL)
    {
        total++;
    }
    if (count != NULL)
    {
        *count = total;
    }
    return vendorTable;
}

const char *probeVendorMatch(const uint8_t *data, size_t length)
{
    for (size_t i = 0; vendorTable[i].name != NULL; i++)
    {
        if (length >= vendorTable[i].length && memcmp(data, vendorTable[i].bytes, vendorTable[i].length) == 0)
        {
            return vendorTable[i].name;
        }
    }
    return NULL;
}

const char *probeStatusName(int status)
{
    switch (status)
    {
    case probeOk:
        return "ok";
    case probeErrTimeout:
        return "timeout";
    case probeErrNetwork:
        return "network";
    case probeErrParse:
        return "parse";
    case probeErrBuild:
        return "build";
    default:
        return "unknown";
    }
}

int probeUdpSend(int fd, const uint8_t *data, size_t length)
{
    ssize_t count = send(fd, data, length, 0);
    return (count == (ssize_t)length) ? 0 : -1;
}

int probeUdpRecv(int fd, uint8_t *data, size_t size, int timeoutMs, size_t *received)
{
    struct pollfd descriptor;
    descriptor.fd = fd;
    descriptor.events = POLLIN;
    descriptor.revents = 0;
    int ready = poll(&descriptor, 1, timeoutMs);
    if (ready < 0)
    {
        return -1;
    }
    if (ready == 0)
    {
        return 1;
    }
    ssize_t count = recv(fd, data, size, 0);
    if (count < 0)
    {
        return -1;
    }
    if (received != NULL)
    {
        *received = (size_t)count;
    }
    return 0;
}

void probeUdpClose(int fd)
{
    if (fd >= 0)
    {
        close(fd);
    }
}

int probeUdpConnect(const char *host, int port, struct probeTransport *transport)
{
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    char portText[16];
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    snprintf(portText, sizeof portText, "%d", port);
    if (getaddrinfo(host, portText, &hints, &addresses) != 0 || addresses == NULL)
    {
        return -1;
    }
    int fd = socket(addresses->ai_family, addresses->ai_socktype, addresses->ai_protocol);
    if (fd < 0)
    {
        freeaddrinfo(addresses);
        return -1;
    }
    if (connect(fd, addresses->ai_addr, addresses->ai_addrlen) != 0)
    {
        close(fd);
        freeaddrinfo(addresses);
        return -1;
    }
    freeaddrinfo(addresses);
    transport->fd = fd;
    transport->send = probeUdpSend;
    transport->recv = probeUdpRecv;
    return fd;
}

int probeUdpBind(int port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        return -1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&address, sizeof address) != 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

int probeExchange(const struct probeTransport *transport, const uint8_t *request, size_t requestLength, uint8_t *response, size_t responseSize, size_t *responseLength, int timeoutMs, int retries, int *attempts)
{
    int used = 0;
    int status = probeErrTimeout;
    for (int attempt = 1; attempt <= retries; attempt++)
    {
        used = attempt;
        if (transport->send(transport->fd, request, requestLength) != 0)
        {
            status = probeErrNetwork;
            break;
        }
        size_t received = 0;
        int recvStatus = transport->recv(transport->fd, response, responseSize, timeoutMs, &received);
        if (recvStatus == 0)
        {
            if (responseLength != NULL)
            {
                *responseLength = received;
            }
            status = probeOk;
            break;
        }
        if (recvStatus < 0)
        {
            status = probeErrNetwork;
            break;
        }
        status = probeErrTimeout;
    }
    if (attempts != NULL)
    {
        *attempts = used;
    }
    return status;
}
