#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "tests.h"
#include "isakmp.h"
#include "probe.h"

static int testBindEphemeral(int fd, struct sockaddr_in *address)
{
    memset(address, 0, sizeof *address);
    address->sin_family = AF_INET;
    address->sin_port = 0;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)address, sizeof *address) != 0)
    {
        return -1;
    }
    socklen_t length = sizeof *address;
    if (getsockname(fd, (struct sockaddr *)address, &length) != 0)
    {
        return -1;
    }
    return 0;
}

static int testOpenPair(int *first, int *second)
{
    int a = socket(AF_INET, SOCK_DGRAM, 0);
    int b = socket(AF_INET, SOCK_DGRAM, 0);
    if (a < 0 || b < 0)
    {
        if (a >= 0)
        {
            close(a);
        }
        if (b >= 0)
        {
            close(b);
        }
        return -1;
    }
    struct sockaddr_in addressA;
    struct sockaddr_in addressB;
    if (testBindEphemeral(a, &addressA) != 0 || testBindEphemeral(b, &addressB) != 0 || connect(a, (struct sockaddr *)&addressB, sizeof addressB) != 0 || connect(b, (struct sockaddr *)&addressA, sizeof addressA) != 0)
    {
        close(a);
        close(b);
        return -1;
    }
    *first = a;
    *second = b;
    return 0;
}

static int scriptedSends = 0;

static int scriptedSend(int fd, const uint8_t *data, size_t length)
{
    scriptedSends++;
    return probeUdpSend(fd, data, length);
}

static int scriptedRecv(int fd, uint8_t *data, size_t size, int timeoutMs, size_t *received)
{
    uint8_t sink[ISAKMPMAXLEN];
    size_t got = 0;
    if (scriptedSends < 2)
    {
        probeUdpRecv(fd, sink, sizeof sink, 1, &got);
        return 1;
    }
    return probeUdpRecv(fd, data, size, timeoutMs, received);
}

static int silentRecv(int fd, uint8_t *data, size_t size, int timeoutMs, size_t *received)
{
    (void)fd;
    (void)data;
    (void)size;
    (void)timeoutMs;
    (void)received;
    return 1;
}

static void testUdpHelpers(void)
{
    int a = -1;
    int b = -1;
    testCheckInt(testOpenPair(&a, &b), 0, "loopback pair setup");
    if (a < 0 || b < 0)
    {
        return;
    }
    uint8_t outgoing[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    testCheckInt(probeUdpSend(a, outgoing, sizeof outgoing), 0, "udp send ok");
    uint8_t incoming[64];
    size_t received = 0;
    testCheckInt(probeUdpRecv(b, incoming, sizeof incoming, 500, &received), 0, "udp recv ok");
    testCheckInt(received, 8, "udp recv length");
    testCheckBytes(incoming, outgoing, 8, "udp recv bytes");
    testCheckInt(probeUdpRecv(b, incoming, sizeof incoming, 20, &received), 1, "udp recv timeout");
    close(a);
    close(b);
}

static void testRetransmit(void)
{
    int a = -1;
    int b = -1;
    testCheckInt(testOpenPair(&a, &b), 0, "retransmit pair setup");
    if (a < 0 || b < 0)
    {
        return;
    }
    uint8_t response[ISAKMPMAXLEN];
    size_t responseLength = 0;
    testHexDecode(testResponseHex, response, sizeof response, &responseLength);
    probeUdpSend(b, response, responseLength);
    probeUdpSend(b, response, responseLength);
    uint8_t request[40];
    memset(request, 0x61, sizeof request);
    struct probeTransport transport;
    transport.fd = a;
    transport.send = scriptedSend;
    transport.recv = scriptedRecv;
    uint8_t reply[ISAKMPMAXLEN];
    size_t replyLength = 0;
    int attempts = 0;
    scriptedSends = 0;
    int status = probeExchange(&transport, request, sizeof request, reply, sizeof reply, &replyLength, 300, 2, &attempts);
    testCheckInt(status, probeOk, "retransmit exchange status");
    testCheckInt(attempts, 2, "retransmit attempts counted");
    testCheckInt(scriptedSends, 2, "retransmit sends counted");
    testCheckInt(replyLength, responseLength, "retransmit reply length");
    testCheckBytes(reply, response, responseLength, "retransmit reply bytes");

    struct probeTransport silent;
    silent.fd = a;
    silent.send = probeUdpSend;
    silent.recv = silentRecv;
    attempts = 0;
    status = probeExchange(&silent, request, sizeof request, reply, sizeof reply, &replyLength, 30, 2, &attempts);
    testCheckInt(status, probeErrTimeout, "silent responder exhausts retries");
    testCheckInt(attempts, 2, "silent responder attempts counted");
    close(a);
    close(b);
}

static void testFillConfig(struct probeConfig *config)
{
    memset(config, 0, sizeof *config);
    config->mode = probeModeAggressive;
    config->timeoutMs = 200;
    config->retries = 2;
    snprintf(config->target, sizeof config->target, "127.0.0.1");
    config->proposal.encryption = enc3des;
    config->proposal.hash = hashSha1;
    config->proposal.authentication = authPsk;
    config->proposal.group = groupModp1024;
    for (int i = 0; i < 8; i++)
    {
        config->initiatorCookie[i] = (uint8_t)(i + 1);
    }
    config->idType = identityUserFqdn;
    config->idProtocol = 0;
    config->idPort = 0;
    memcpy(config->idData, "victim@target", 13);
    config->idLength = 13;
    memset(config->keyExchange, 0x22, 16);
    config->keyExchangeLength = 16;
}

static void testProbeBuilders(void)
{
    struct probeConfig config;
    testFillConfig(&config);
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testCheckInt(probeBuildAggressive(&config, packet, sizeof packet, &length), probeOk, "aggressive build status");
    testCheckInt(length, 113, "aggressive build length");
    testCheckHex(packet, testAggressiveHex, "aggressive build vector");

    config.mode = probeModeMain;
    testCheckInt(probeBuildMain(&config, packet, sizeof packet, &length), probeOk, "main build status");
    testCheckInt(length, 72, "main build length");
    testCheckHex(packet, testMainHex, "main build vector");

    config.mode = probeModeAggressive;
    testCheckInt(probeBuildAggressive(&config, packet, 40, &length), probeErrBuild, "aggressive build rejects small buffer");
    config.keyExchangeLength = 0;
    testCheckInt(probeBuildAggressive(&config, packet, sizeof packet, &length), probeErrBuild, "aggressive build rejects empty ke");
}

static void testProbeRun(void)
{
    int a = -1;
    int b = -1;
    testCheckInt(testOpenPair(&a, &b), 0, "probe run pair setup");
    if (a < 0 || b < 0)
    {
        return;
    }
    uint8_t response[ISAKMPMAXLEN];
    size_t responseLength = 0;
    testHexDecode(testResponseHex, response, sizeof response, &responseLength);
    probeUdpSend(b, response, responseLength);
    probeUdpSend(b, response, responseLength);
    struct probeConfig config;
    testFillConfig(&config);
    struct probeTransport transport;
    transport.fd = a;
    transport.send = scriptedSend;
    transport.recv = scriptedRecv;
    struct probeResult result;
    scriptedSends = 0;
    testCheckInt(probeRun(&config, &transport, &result), probeOk, "probe run status");
    testCheckInt(result.attempts, 2, "probe run attempts");
    testCheckInt(result.status, probeOk, "probe run result status");
    testCheckStr(result.target, "127.0.0.1", "probe run target");
    testCheckInt(result.mode, probeModeAggressive, "probe run mode");
    testCheckInt(result.header.exchange, exchangeAggressive, "probe run header exchange");
    testCheck(result.hasSa == 1, "probe run has sa");
    testCheckInt(result.chosen.encryption, enc3des, "probe run chosen encryption");
    testCheckInt(result.chosen.hash, hashSha1, "probe run chosen hash");
    testCheckInt(result.chosen.authentication, authPsk, "probe run chosen authentication");
    testCheckInt(result.chosen.group, groupModp1024, "probe run chosen group");
    testCheck(result.hasKe == 1, "probe run has ke");
    testCheckInt(result.keLength, 16, "probe run ke length");
    testCheck(result.hasNonce == 1, "probe run has nonce");
    testCheckInt(result.nonceLength, 16, "probe run nonce length");
    uint8_t nonceExpected[16];
    memset(nonceExpected, 0x55, sizeof nonceExpected);
    testCheckBytes(result.nonceData, nonceExpected, 16, "probe run nonce bytes");
    testCheck(result.hasId == 1, "probe run has id");
    testCheckInt(result.idType, identityIpv4, "probe run id type");
    testCheckInt(result.idPort, 500, "probe run id port");
    testCheckInt(result.vidCount, 2, "probe run vid count");
    testCheckStr(result.vidNames[0], "Cisco Unity", "probe run vid 0");
    testCheckStr(result.vidNames[1], "RFC 3947 NAT traversal", "probe run vid 1");

    struct probeTransport silent;
    silent.fd = a;
    silent.send = probeUdpSend;
    silent.recv = silentRecv;
    struct probeResult timeoutResult;
    config.timeoutMs = 30;
    testCheckInt(probeRun(&config, &silent, &timeoutResult), probeErrTimeout, "probe run timeout status");
    testCheckInt(timeoutResult.attempts, 2, "probe run timeout attempts");
    close(a);
    close(b);
}

void runTransportTests(void)
{
    testUdpHelpers();
    testRetransmit();
    testProbeBuilders();
    testProbeRun();
}
