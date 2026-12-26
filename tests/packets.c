#include <stdio.h>
#include <string.h>
#include "tests.h"
#include "isakmp.h"

int testChecks = 0;
int testFailures = 0;

void testCheck(int condition, const char *label)
{
    testChecks++;
    if (!condition)
    {
        testFailures++;
        printf("fail: %s\n", label);
    }
}

void testCheckInt(long actual, long expected, const char *label)
{
    testChecks++;
    if (actual != expected)
    {
        testFailures++;
        printf("fail: %s (actual %ld expected %ld)\n", label, actual, expected);
    }
}

void testCheckStr(const char *actual, const char *expected, const char *label)
{
    testChecks++;
    if (actual == NULL || expected == NULL || strcmp(actual, expected) != 0)
    {
        testFailures++;
        printf("fail: %s (actual %s expected %s)\n", label, actual == NULL ? "null" : actual, expected == NULL ? "null" : expected);
    }
}

void testCheckBytes(const uint8_t *actual, const uint8_t *expected, size_t length, const char *label)
{
    testChecks++;
    if (memcmp(actual, expected, length) != 0)
    {
        testFailures++;
        printf("fail: %s (byte mismatch over %zu bytes)\n", label, length);
    }
}

void testSummary(void)
{
    printf("%d checks, %d failures\n", testChecks, testFailures);
}

int testHexDecode(const char *hex, uint8_t *out, size_t size, size_t *length)
{
    size_t textLength = strlen(hex);
    if (textLength % 2 != 0 || textLength / 2 > size)
    {
        return -1;
    }
    for (size_t i = 0; i < textLength; i++)
    {
        char c = hex[i];
        int value;
        if (c >= '0' && c <= '9')
        {
            value = c - '0';
        }
        else if (c >= 'a' && c <= 'f')
        {
            value = c - 'a' + 10;
        }
        else if (c >= 'A' && c <= 'F')
        {
            value = c - 'A' + 10;
        }
        else
        {
            return -1;
        }
        if (i % 2 == 0)
        {
            out[i / 2] = (uint8_t)(value << 4);
        }
        else
        {
            out[i / 2] |= (uint8_t)value;
        }
    }
    *length = textLength / 2;
    return 0;
}

void testCheckHex(const uint8_t *actual, const char *expectedHex, const char *label)
{
    uint8_t expected[ISAKMPMAXLEN];
    size_t expectedLength = 0;
    if (testHexDecode(expectedHex, expected, sizeof expected, &expectedLength) != 0)
    {
        testFailures++;
        printf("fail: %s (bad fixture hex)\n", label);
        testChecks++;
        return;
    }
    testCheckBytes(actual, expected, expectedLength, label);
}

const char testAggressiveHex[] =
    "0102030405060708" "0000000000000000" "01" "10" "04" "00" "00000000" "00000071"
    "0400002c" "00000001" "00000001" "00000020" "01010001" "00000018" "01010000"
    "80010005" "80020002" "80030001" "80040002"
    "05000014" "22222222222222222222222222222222"
    "00000015" "03" "00" "0000" "76696374696d40746172676574";

static const char headerVectorHex[] =
    "0102030405060708" "0000000000000000" "01" "10" "04" "00" "11223344" "00000071";

static const char saVectorHex[] =
    "0000002c" "00000001" "00000001" "00000020" "01010001" "00000018" "01010000"
    "80010005" "80020002" "80030001" "80040002";

static const char saLifeVectorHex[] =
    "00000038" "00000001" "00000001" "0000002c" "01010001" "00000024" "01010000"
    "80010005" "80020002" "80030001" "80040002"
    "800b0001" "000c0004" "00000078";

const char testMainHex[] =
    "0102030405060708" "0000000000000000" "01" "10" "02" "00" "00000000" "00000048"
    "0000002c" "00000001" "00000001" "00000020" "01010001" "00000018" "01010000"
    "80010005" "80020002" "80030001" "80040002";

static void testHeaderCodec(void)
{
    struct isakmpHeader header;
    uint8_t encoded[ISAKMPHDRLEN];
    memset(&header, 0, sizeof header);
    for (int i = 0; i < 8; i++)
    {
        header.initiator[i] = (uint8_t)(i + 1);
    }
    header.nextPayload = payloadSa;
    header.version = ISAKMPVERSION;
    header.exchange = exchangeAggressive;
    header.flags = 0;
    header.messageId = 0x11223344u;
    header.length = 0x71u;
    testCheckInt(isakmpEncodeHeader(&header, encoded, sizeof encoded), ISAKMPHDRLEN, "header encode length");
    testCheckHex(encoded, headerVectorHex, "header encode vector");

    struct isakmpHeader parsed;
    testCheckInt(isakmpParseHeader(encoded, sizeof encoded, &parsed), 0, "header parse status");
    testCheckBytes(parsed.initiator, header.initiator, 8, "header parse initiator cookie");
    testCheckInt(parsed.nextPayload, payloadSa, "header parse next payload");
    testCheckInt(parsed.version, ISAKMPVERSION, "header parse version");
    testCheckInt(parsed.exchange, exchangeAggressive, "header parse exchange");
    testCheckInt(parsed.messageId, 0x11223344u, "header parse message id");
    testCheckInt(parsed.length, 0x71u, "header parse length");
    testCheckInt(isakmpParseHeader(encoded, 10, &parsed), -1, "header parse rejects truncated");
}

static void testSaCodec(void)
{
    struct saProposal proposal = {enc3des, hashSha1, authPsk, groupModp1024, 0};
    uint8_t encoded[128];
    int length = isakmpEncodeSa(&proposal, payloadNone, encoded, sizeof encoded);
    testCheckInt(length, 44, "sa encode length");
    testCheckHex(encoded, saVectorHex, "sa encode tv vector");

    struct saProposal withLife = {enc3des, hashSha1, authPsk, groupModp1024, 120};
    length = isakmpEncodeSa(&withLife, payloadNone, encoded, sizeof encoded);
    testCheckInt(length, 56, "sa encode length with life");
    testCheckHex(encoded, saLifeVectorHex, "sa encode tlv vector");

    length = isakmpEncodeSa(&proposal, payloadNone, encoded, 20);
    testCheckInt(length, -1, "sa encode rejects small buffer");
}

static void testAggressiveAssembly(void)
{
    struct saProposal proposal = {enc3des, hashSha1, authPsk, groupModp1024, 0};
    uint8_t sa[64];
    uint8_t ke[32];
    uint8_t keBody[16];
    uint8_t identity[32];
    uint8_t packet[ISAKMPMAXLEN];
    int saLength = isakmpEncodeSa(&proposal, payloadKeyExchange, sa, sizeof sa);
    testCheckInt(saLength, 44, "aggressive assembly sa length");
    memset(keBody, 0x22, sizeof keBody);
    int keLength = isakmpEncodeSimple(payloadKeyExchange, payloadIdentity, keBody, sizeof keBody, ke, sizeof ke);
    testCheckInt(keLength, 20, "aggressive assembly ke length");
    int idLength = isakmpEncodeId(payloadNone, identityUserFqdn, 0, 0, (const uint8_t *)"victim@target", 13, identity, sizeof identity);
    testCheckInt(idLength, 21, "aggressive assembly identity length");
    struct payloadPart parts[3];
    parts[0].type = payloadSa;
    parts[0].data = sa;
    parts[0].length = (size_t)saLength;
    parts[1].type = payloadKeyExchange;
    parts[1].data = ke;
    parts[1].length = (size_t)keLength;
    parts[2].type = payloadIdentity;
    parts[2].data = identity;
    parts[2].length = (size_t)idLength;
    struct isakmpHeader header;
    memset(&header, 0, sizeof header);
    for (int i = 0; i < 8; i++)
    {
        header.initiator[i] = (uint8_t)(i + 1);
    }
    header.exchange = exchangeAggressive;
    int total = isakmpEncodePacket(&header, parts, 3, packet, sizeof packet);
    testCheckInt(total, 113, "aggressive assembly packet length");
    testCheckHex(packet, testAggressiveHex, "aggressive assembly packet vector");

    struct payloadPart huge[4];
    memcpy(huge, parts, sizeof parts);
    total = isakmpEncodePacket(&header, huge, 3, packet, 40);
    testCheckInt(total, -1, "aggressive assembly rejects small buffer");
}

static void testMainAssembly(void)
{
    struct saProposal proposal = {enc3des, hashSha1, authPsk, groupModp1024, 0};
    uint8_t sa[64];
    uint8_t packet[ISAKMPMAXLEN];
    int saLength = isakmpEncodeSa(&proposal, payloadNone, sa, sizeof sa);
    struct payloadPart parts[1];
    parts[0].type = payloadSa;
    parts[0].data = sa;
    parts[0].length = (size_t)saLength;
    struct isakmpHeader header;
    memset(&header, 0, sizeof header);
    for (int i = 0; i < 8; i++)
    {
        header.initiator[i] = (uint8_t)(i + 1);
    }
    header.exchange = exchangeIdentityProtect;
    int total = isakmpEncodePacket(&header, parts, 1, packet, sizeof packet);
    testCheckInt(total, 72, "main assembly packet length");
    testCheckHex(packet, testMainHex, "main assembly packet vector");
}

static void testRandomFill(void)
{
    uint8_t a[16];
    uint8_t b[16];
    isakmpRandom(a, sizeof a);
    isakmpRandom(b, sizeof b);
    testCheck(memcmp(a, b, sizeof a) != 0, "random fills distinct buffers");
}

int main(void)
{
    runPacketTests();
    runParseTests();
    runTransportTests();
    runOutputTests();
    runCliTests();
    testSummary();
    return testFailures == 0 ? 0 : 1;
}

void runPacketTests(void)
{
    testHeaderCodec();
    testSaCodec();
    testAggressiveAssembly();
    testMainAssembly();
    testRandomFill();
}
