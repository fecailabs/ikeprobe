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

void runParseTests(void)
{
    testResponseHeader();
    testResponsePayloads();
    testParseRejections();
    testLifeRoundtrip();
    testSaTailRejection();
    testVendorTable();
}
