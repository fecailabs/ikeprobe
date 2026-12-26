#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "tests.h"
#include "isakmp.h"
#include "probe.h"

const char testResponseHex[] =
    "0102030405060708" "a1b2c3d4e5f60718" "01" "10" "04" "00" "00000000" "000000a4"
    "0400002c" "00000001" "00000001" "00000020" "01010001" "00000018" "01010000"
    "80010005" "80020002" "80030001" "80040002"
    "05000014" "44444444444444444444444444444444"
    "0a00000c" "01" "11" "01f4" "c0a80001"
    "0d000014" "55555555555555555555555555555555"
    "0d000014" "12f5f28c457168a9702d9fe274cc0100"
    "00000014" "4a131c81070358455c5728f20e95452f";

static void testResponseHeader(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testCheckInt(testHexDecode(testResponseHex, packet, sizeof packet, &length), 0, "response fixture decodes");
    testCheckInt(length, 164, "response fixture length");
    struct isakmpHeader header;
    testCheckInt(isakmpParseHeader(packet, length, &header), 0, "response header parse");
    testCheckInt(header.exchange, exchangeAggressive, "response header exchange");
    testCheckInt(header.version, ISAKMPVERSION, "response header version");
    testCheckInt(header.length, 164, "response header length field");
    uint8_t responder[8] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18};
    testCheckBytes(header.responder, responder, 8, "response header responder cookie");
}

static void testResponsePayloads(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testHexDecode(testResponseHex, packet, sizeof packet, &length);
    struct parsedPayload payloads[32];
    int count = isakmpParsePayloads(packet, length, payloads, 32);
    testCheckInt(count, 6, "response payload count");
    if (count != 6)
    {
        return;
    }
    testCheckInt(payloads[0].type, payloadSa, "response payload 0 type");
    testCheckInt(payloads[1].type, payloadKeyExchange, "response payload 1 type");
    testCheckInt(payloads[2].type, payloadIdentity, "response payload 2 type");
    testCheckInt(payloads[3].type, payloadNonce, "response payload 3 type");
    testCheckInt(payloads[4].type, payloadVendor, "response payload 4 type");
    testCheckInt(payloads[5].type, payloadVendor, "response payload 5 type");

    struct saProposal chosen;
    testCheckInt(isakmpParseSa(payloads[0].data, payloads[0].length, &chosen), 0, "response sa parse");
    testCheckInt(chosen.encryption, enc3des, "response sa encryption");
    testCheckInt(chosen.hash, hashSha1, "response sa hash");
    testCheckInt(chosen.authentication, authPsk, "response sa authentication");
    testCheckInt(chosen.group, groupModp1024, "response sa group");
    testCheckInt(chosen.lifeSeconds, 0, "response sa life");

    testCheckInt(payloads[1].length, 16, "response ke length");
    uint8_t keExpected[16];
    memset(keExpected, 0x44, sizeof keExpected);
    testCheckBytes(payloads[1].data, keExpected, 16, "response ke bytes");

    uint8_t idType = 0;
    uint8_t protocol = 0;
    uint16_t port = 0;
    testCheckInt(isakmpParseId(payloads[2].data, payloads[2].length, &idType, &protocol, &port), 0, "response id parse");
    testCheckInt(idType, identityIpv4, "response id type");
    testCheckInt(protocol, 17, "response id protocol");
    testCheckInt(port, 500, "response id port");
    testCheckInt(payloads[2].length, 8, "response id data length");
    uint8_t idExpected[4] = {0xc0, 0xa8, 0x00, 0x01};
    testCheckBytes(payloads[2].data + 4, idExpected, 4, "response id data bytes");

    testCheckInt(payloads[3].length, 16, "response nonce length");
    uint8_t nonceExpected[16];
    memset(nonceExpected, 0x55, sizeof nonceExpected);
    testCheckBytes(payloads[3].data, nonceExpected, 16, "response nonce bytes");

    testCheckInt(payloads[4].length, 16, "response vendor 1 length");
    testCheckInt(payloads[5].length, 16, "response vendor 2 length");
}

static void testParseRejections(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testHexDecode(testResponseHex, packet, sizeof packet, &length);
    struct parsedPayload payloads[32];
    testCheck(isakmpParsePayloads(packet, 30, payloads, 32) < 0, "payload parse rejects truncated packet");
    testCheck(isakmpParsePayloads(packet, ISAKMPHDRLEN - 1, payloads, 32) < 0, "payload parse rejects short header");
    uint8_t badLength[64];
    memcpy(badLength, packet, sizeof badLength);
    badLength[30] = 0;
    badLength[31] = 3;
    testCheck(isakmpParsePayloads(badLength, length, payloads, 32) < 0, "payload parse rejects short payload length");
    testCheck(isakmpParsePayloads(packet, length, payloads, 2) == -2, "payload parse rejects full table");

    struct saProposal chosen;
    testCheckInt(isakmpParseSa(payloads[0].data, 4, &chosen), -1, "sa parse rejects short body");
    uint8_t badDoi[64];
    memcpy(badDoi, payloads[0].data, payloads[0].length);
    badDoi[2] = 9;
    testCheckInt(isakmpParseSa(badDoi, payloads[0].length, &chosen), -1, "sa parse rejects bad doi");

    uint8_t idType = 0;
    uint8_t protocol = 0;
    uint16_t port = 0;
    testCheckInt(isakmpParseId(payloads[2].data, 2, &idType, &protocol, &port), -1, "id parse rejects short body");
}

static void testLifeRoundtrip(void)
{
    struct saProposal withLife = {encAes, hashMd5, authPsk, groupModp2048, 3600};
    uint8_t sa[64];
    int saLength = isakmpEncodeSa(&withLife, payloadNone, sa, sizeof sa);
    testCheckInt(saLength, 56, "life sa encode length");
    struct saProposal parsed;
    testCheckInt(isakmpParseSa(sa + ISAKMPGENLEN, (size_t)saLength - ISAKMPGENLEN, &parsed), 0, "life sa parse status");
    testCheckInt(parsed.encryption, encAes, "life sa parsed encryption");
    testCheckInt(parsed.hash, hashMd5, "life sa parsed hash");
    testCheckInt(parsed.group, groupModp2048, "life sa parsed group");
    testCheckInt(parsed.lifeSeconds, 3600, "life sa parsed life seconds");
}

static void testSaTailRejection(void)
{
    struct saProposal proposal = {enc3des, hashSha1, authPsk, groupModp1024, 0};
    uint8_t sa[64];
    int saLength = isakmpEncodeSa(&proposal, payloadNone, sa, sizeof sa);
    size_t bodyLength = (size_t)saLength - ISAKMPGENLEN;
    uint8_t padded[80];
    memcpy(padded, sa, (size_t)saLength);
    padded[16] = 0;
    padded[17] = 0;
    padded[18] = 0;
    padded[19] = (uint8_t)(bodyLength + 3);
    testCheckInt(isakmpParseSa(padded + ISAKMPGENLEN, bodyLength + 3, &proposal), -1, "sa parse rejects trailing bytes");
}

static void testVendorTable(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testHexDecode(testResponseHex, packet, sizeof packet, &length);
    struct parsedPayload payloads[32];
    int count = isakmpParsePayloads(packet, length, payloads, 32);
    testCheckInt(count, 6, "vendor fixture payload count");
    if (count != 6)
    {
        return;
    }
    testCheckStr(probeVendorMatch(payloads[4].data, payloads[4].length), "Cisco Unity", "vendor match cisco unity");
    testCheckStr(probeVendorMatch(payloads[5].data, payloads[5].length), "RFC 3947 NAT traversal", "vendor match rfc 3947");

    size_t tableCount = 0;
    const struct vendorSignature *table = probeVendorTable(&tableCount);
    testCheck(tableCount >= 8, "vendor table has at least 8 entries");
    int namesOk = 1;
    int lengthsOk = 1;
    for (size_t i = 0; i < tableCount; i++)
    {
        if (table[i].name == NULL || table[i].name[0] == 0)
        {
            namesOk = 0;
        }
        if (table[i].bytes == NULL || table[i].length < 3 || table[i].length > PROBEVIDLENMAX)
        {
            lengthsOk = 0;
        }
    }
    testCheck(namesOk == 1, "vendor table names nonempty");
    testCheck(lengthsOk == 1, "vendor table signature lengths sane");
    int uniqueOk = 1;
    for (size_t i = 0; i < tableCount && uniqueOk == 1; i++)
    {
        for (size_t j = i + 1; j < tableCount; j++)
        {
            size_t shared = table[i].length < table[j].length ? table[i].length : table[j].length;
            if (memcmp(table[i].bytes, table[j].bytes, shared) == 0)
            {
                uniqueOk = 0;
            }
        }
    }
    testCheck(uniqueOk == 1, "vendor table signatures unique");

    uint8_t checkpoint[24];
    memcpy(checkpoint, table[8].bytes, table[8].length);
    memset(checkpoint + table[8].length, 0x41, 4);
    testCheckStr(probeVendorMatch(checkpoint, table[8].length + 4), "CheckPoint Firewall-1", "vendor match checkpoint with trailing bytes");
    uint8_t nortel[12];
    memcpy(nortel, table[9].bytes, table[9].length);
    memset(nortel + table[9].length, 0x99, 5);
    testCheckStr(probeVendorMatch(nortel, sizeof nortel), "Nortel Contivity", "vendor match nortel prefix");

    uint8_t unknown[16];
    memset(unknown, 0xab, sizeof unknown);
    testCheck(probeVendorMatch(unknown, sizeof unknown) == NULL, "vendor match rejects unknown bytes");
    testCheck(probeVendorMatch(table[6].bytes, 8) == NULL, "vendor match rejects truncated signature");
    testCheck(probeVendorMatch(NULL, 0) == NULL, "vendor match rejects empty");
}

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

void runParseTests(void)
{
    testResponseHeader();
    testResponsePayloads();
    testParseRejections();
    testLifeRoundtrip();
    testSaTailRejection();
    testVendorTable();
    testUdpHelpers();
    testRetransmit();
    testProbeBuilders();
    testProbeRun();
}
