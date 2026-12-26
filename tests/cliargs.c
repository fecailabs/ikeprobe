#include <stdio.h>
#include <string.h>
#include "tests.h"
#include "isakmp.h"
#include "probe.h"
#include "cli.h"
#include "output.h"

static void testHexHelpers(void)
{
    uint8_t bytes[16];
    size_t length = 0;
    testCheckInt(cliParseHex("aabbcc", bytes, sizeof bytes, &length), 0, "cli parse hex ok");
    testCheckInt(length, 3, "cli parse hex length");
    uint8_t expected[3] = {0xaa, 0xbb, 0xcc};
    testCheckBytes(bytes, expected, 3, "cli parse hex bytes");
    testCheck(cliParseHex("aab", bytes, sizeof bytes, &length) == -1, "cli parse hex rejects odd length");
    testCheck(cliParseHex("zz", bytes, sizeof bytes, &length) == -1, "cli parse hex rejects bad chars");
    testCheck(cliParseHex("aabbccddeeff00112233445566778899aabb", bytes, sizeof bytes, &length) == -1, "cli parse hex rejects overflow");
    char hex[32];
    uint8_t source[3] = {0xde, 0xad, 0x01};
    cliHexEncode(source, 3, hex, sizeof hex);
    testCheckStr(hex, "dead01", "cli hex encode");
    cliHexEncode(source, 3, hex, 5);
    testCheckStr(hex, "dead", "cli hex encode truncates safely");
}

static void testArgParsers(void)
{
    testCheckInt(cliParseMode("main"), probeModeMain, "cli parse mode main");
    testCheckInt(cliParseMode("aggressive"), probeModeAggressive, "cli parse mode aggressive");
    testCheckInt(cliParseMode("stealth"), -1, "cli parse mode rejects unknown");
    testCheckInt(cliParseIdentityKind("auto"), 0, "cli parse idkind auto");
    testCheckInt(cliParseIdentityKind("ipv4"), identityIpv4, "cli parse idkind ipv4");
    testCheckInt(cliParseIdentityKind("userfqdn"), identityUserFqdn, "cli parse idkind userfqdn");
    testCheckInt(cliParseIdentityKind("mac"), -1, "cli parse idkind rejects unknown");

    struct saProposal proposal;
    testCheckInt(cliParseProposal("3des,sha1,group2", &proposal), 0, "cli parse proposal ok");
    testCheckInt(proposal.encryption, enc3des, "cli parse proposal encryption");
    testCheckInt(proposal.hash, hashSha1, "cli parse proposal hash");
    testCheckInt(proposal.authentication, authPsk, "cli parse proposal auth default");
    testCheckInt(proposal.group, groupModp1024, "cli parse proposal group");
    testCheckInt(cliParseProposal("aes,md5,sig,group14", &proposal), 0, "cli parse proposal variant ok");
    testCheckInt(proposal.encryption, encAes, "cli parse proposal variant encryption");
    testCheckInt(proposal.authentication, authSignature, "cli parse proposal variant auth");
    testCheckInt(cliParseProposal("camellia", &proposal), -1, "cli parse proposal rejects unknown token");

    struct probeConfig config;
    memset(&config, 0, sizeof config);
    testCheckInt(cliSetIdentity(&config, "victim@target", 0), 0, "cli set identity auto");
    testCheckInt(config.idType, identityUserFqdn, "cli set identity auto user fqdn");
    testCheckInt(config.idLength, 13, "cli set identity length");
    testCheckInt(cliSetIdentity(&config, "192.168.0.5", identityIpv4), 0, "cli set identity ipv4");
    testCheckInt(config.idType, identityIpv4, "cli set identity ipv4 type");
    testCheckInt(config.idProtocol, 17, "cli set identity ipv4 protocol");
    testCheckInt(config.idPort, 500, "cli set identity ipv4 port");
    testCheckInt(config.idLength, 4, "cli set identity ipv4 length");
    uint8_t ipv4[4] = {0xc0, 0xa8, 0x00, 0x05};
    testCheckBytes(config.idData, ipv4, 4, "cli set identity ipv4 bytes");
    testCheck(cliSetIdentity(&config, "999.9.9.9", identityIpv4) == -1, "cli set identity rejects bad ipv4");
}

static void testBuildCommand(void)
{
    struct cliBuildSpec spec;
    memset(&spec, 0, sizeof spec);
    spec.mode = probeModeAggressive;
    spec.identity = "victim@target";
    spec.spipHex = "0102030405060708";
    spec.keHex = "22222222222222222222222222222222";
    spec.proposalSpec = "3des,sha1,psk,group2";
    struct probeConfig config;
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testCheckInt(cliBuildPacket(&spec, &config, packet, sizeof packet, &length), probeOk, "cli build status");
    testCheckInt(length, 113, "cli build length");
    testCheckHex(packet, testAggressiveHex, "cli build vector matches codec");

    spec.spipHex = "short";
    testCheckInt(cliBuildPacket(&spec, &config, packet, sizeof packet, &length), probeErrBuild, "cli build rejects bad spip");
    spec.spipHex = "0102030405060708";
    spec.proposalSpec = "bogus";
    testCheckInt(cliBuildPacket(&spec, &config, packet, sizeof packet, &length), probeErrBuild, "cli build rejects bad proposal");
}

static void testSummarize(void)
{
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    testHexDecode(testResponseHex, packet, sizeof packet, &length);
    char text[2048];
    char json[2048];
    testCheckInt(cliSummarize(packet, length, 0, text, sizeof text), 0, "cli summarize text status");
    testCheck(strstr(text, "exchange: aggressive") != NULL, "cli summarize text exchange");
    testCheckInt(cliSummarize(packet, length, 1, json, sizeof json), 0, "cli summarize json status");
    testCheck(strstr(json, "\"payloads\":[") != NULL, "cli summarize json payloads");
    testCheck(cliSummarize(packet, 12, 0, text, sizeof text) == -1, "cli summarize rejects truncated");
}

void runCliTests(void)
{
    testHexHelpers();
    testArgParsers();
    testBuildCommand();
    testSummarize();
}
