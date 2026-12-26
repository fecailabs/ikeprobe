#include <stdio.h>
#include <string.h>
#include "tests.h"
#include "isakmp.h"
#include "probe.h"
#include "output.h"

static void buildResult(struct probeResult *result)
{
    memset(result, 0, sizeof *result);
    snprintf(result->target, sizeof result->target, "127.0.0.1");
    result->mode = probeModeAggressive;
    result->attempts = 2;
    result->status = probeOk;
    for (int i = 0; i < 8; i++)
    {
        result->header.initiator[i] = (uint8_t)(i + 1);
    }
    uint8_t responder[8] = {0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18};
    memcpy(result->header.responder, responder, 8);
    result->header.exchange = exchangeAggressive;
    result->hasSa = 1;
    result->chosen.encryption = enc3des;
    result->chosen.hash = hashSha1;
    result->chosen.authentication = authPsk;
    result->chosen.group = groupModp1024;
    result->hasKe = 1;
    result->keLength = 16;
    memset(result->keData, 0x44, result->keLength);
    result->hasNonce = 1;
    result->nonceLength = 16;
    memset(result->nonceData, 0x55, result->nonceLength);
    result->hasId = 1;
    result->idType = identityIpv4;
    result->idProtocol = 17;
    result->idPort = 500;
    result->idLength = 4;
    result->idData[0] = 0xc0;
    result->idData[1] = 0xa8;
    result->idData[2] = 0x00;
    result->idData[3] = 0x01;
    result->vidCount = 2;
    size_t tableCount = 0;
    const struct vendorSignature *table = probeVendorTable(&tableCount);
    result->vidLengths[0] = 16;
    memcpy(result->vidData[0], table[6].bytes, 16);
    result->vidNames[0] = table[6].name;
    result->vidLengths[1] = 16;
    memcpy(result->vidData[1], table[0].bytes, 16);
    result->vidNames[1] = table[0].name;
}

static void testProbeRenderers(void)
{
    struct probeResult result;
    buildResult(&result);
    char text[2048];
    char json[2048];
    testCheckInt(outputProbeText(&result, text, sizeof text), 0, "probe text status");
    testCheck(strstr(text, "attempts: 2") != NULL, "probe text attempts");
    testCheck(strstr(text, "encryption=3des hash=sha1 authentication=psk group=modp1024") != NULL, "probe text chosen proposal");
    testCheck(strstr(text, "192.168.0.1") != NULL, "probe text identity dotted");
    testCheck(strstr(text, "Cisco Unity 12f5f28c457168a9702d9fe274cc0100") != NULL, "probe text vendor line");
    testCheck(strstr(text, "no psk hash is computed") != NULL, "probe text honesty note");
    testCheckInt(outputProbeText(&result, text, 32), -1, "probe text rejects small buffer");
    testCheckInt(outputProbeJson(&result, json, sizeof json), 0, "probe json status");
    testCheck(strstr(json, "\"attempts\":2") != NULL, "probe json attempts");
    testCheck(strstr(json, "\"mode\":\"aggressive\"") != NULL, "probe json mode");
    testCheck(strstr(json, "\"encryption\":\"3des\"") != NULL, "probe json encryption");
    testCheck(strstr(json, "\"identity\":{\"type\":\"ipv4\",\"protocol\":17,\"port\":500") != NULL, "probe json identity shape");
    testCheck(strstr(json, "\"vendors\":[{\"name\":\"Cisco Unity\",\"bytes\":\"12f5f28c457168a9702d9fe274cc0100\"}") != NULL, "probe json vendors shape");
    testCheck(strstr(json, "null") == NULL, "probe json has no unmatched vendors");
    testCheckInt(outputProbeJson(&result, json, 16), -1, "probe json rejects small buffer");
}

static void testSummaryRenderers(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testHexDecode(testResponseHex, packet, sizeof packet, &length);
    struct isakmpHeader header;
    testCheckInt(isakmpParseHeader(packet, length, &header), 0, "summary header parse");
    struct parsedPayload payloads[32];
    int count = isakmpParsePayloads(packet, length, payloads, 32);
    testCheckInt(count, 6, "summary payload count");
    char text[2048];
    char json[2048];
    testCheckInt(outputSummaryText(&header, payloads, count, text, sizeof text), 0, "summary text status");
    testCheck(strstr(text, "exchange: aggressive") != NULL, "summary text exchange");
    testCheck(strstr(text, "payloads: sa(40) keyExchange(16) identity(8) nonce(16) vendor(16) vendor(16)") != NULL, "summary text payload line");
    testCheck(strstr(text, "RFC 3947 NAT traversal") != NULL, "summary text vendor names");
    testCheckInt(outputSummaryText(&header, payloads, count, text, 24), -1, "summary text rejects small buffer");
    testCheckInt(outputSummaryJson(&header, payloads, count, json, sizeof json), 0, "summary json status");
    testCheck(strstr(json, "\"payloads\":[{\"type\":\"sa\",\"length\":40}") != NULL, "summary json payloads shape");
    testCheck(strstr(json, "\"messageId\":\"00000000\"") != NULL, "summary json message id");
    testCheck(strstr(json, "{\"name\":\"RFC 3947 NAT traversal\",\"bytes\":\"4a131c81070358455c5728f20e95452f\"}") != NULL, "summary json vendor shape");
    testCheckInt(outputSummaryJson(&header, payloads, count, json, 16), -1, "summary json rejects small buffer");
}

static void testVendorsRenderer(void)
{
    char text[4096];
    testCheckInt(outputVendorsText(text, sizeof text), 0, "vendors text status");
    testCheck(strstr(text, "vendor signatures: 14") != NULL, "vendors text count");
    testCheck(strstr(text, "CheckPoint Firewall-1 f4ed19e0c114eb516faaac0ee37daf2807b4381f (20 bytes)") != NULL, "vendors text checkpoint entry");
    testCheckInt(outputVendorsText(text, 16), -1, "vendors text rejects small buffer");
}

void runOutputTests(void)
{
    testProbeRenderers();
    testSummaryRenderers();
    testVendorsRenderer();
}
