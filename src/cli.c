#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include "cli.h"
#include "isakmp.h"
#include "output.h"
#include "probe.h"

int cliParseHex(const char *text, uint8_t *out, size_t size, size_t *length)
{
    if (text == NULL)
    {
        return -1;
    }
    size_t textLength = strlen(text);
    if (textLength % 2 != 0 || textLength / 2 > size)
    {
        return -1;
    }
    for (size_t i = 0; i < textLength; i++)
    {
        char c = text[i];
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

void cliHexEncode(const uint8_t *data, size_t length, char *out, size_t size)
{
    size_t pos = 0;
    for (size_t i = 0; i < length && pos + 2 < size; i++)
    {
        snprintf(out + pos, 3, "%02x", data[i]);
        pos += 2;
    }
    out[pos] = 0;
}

int cliParseProposal(const char *spec, struct saProposal *proposal)
{
    proposal->encryption = enc3des;
    proposal->hash = hashSha1;
    proposal->authentication = authPsk;
    proposal->group = groupModp1024;
    proposal->lifeSeconds = 0;
    if (spec == NULL || spec[0] == 0)
    {
        return 0;
    }
    char buffer[256];
    if (strlen(spec) >= sizeof buffer)
    {
        return -1;
    }
    strcpy(buffer, spec);
    char *save = NULL;
    char *token = strtok_r(buffer, ",", &save);
    while (token != NULL)
    {
        if (strcmp(token, "des") == 0)
        {
            proposal->encryption = encDes;
        }
        else if (strcmp(token, "3des") == 0)
        {
            proposal->encryption = enc3des;
        }
        else if (strcmp(token, "aes") == 0)
        {
            proposal->encryption = encAes;
        }
        else if (strcmp(token, "md5") == 0)
        {
            proposal->hash = hashMd5;
        }
        else if (strcmp(token, "sha1") == 0)
        {
            proposal->hash = hashSha1;
        }
        else if (strcmp(token, "psk") == 0)
        {
            proposal->authentication = authPsk;
        }
        else if (strcmp(token, "sig") == 0)
        {
            proposal->authentication = authSignature;
        }
        else if (strcmp(token, "group1") == 0)
        {
            proposal->group = groupModp768;
        }
        else if (strcmp(token, "group2") == 0)
        {
            proposal->group = groupModp1024;
        }
        else if (strcmp(token, "group5") == 0)
        {
            proposal->group = groupModp1536;
        }
        else if (strcmp(token, "group14") == 0)
        {
            proposal->group = groupModp2048;
        }
        else
        {
            return -1;
        }
        token = strtok_r(NULL, ",", &save);
    }
    return 0;
}

int cliParseMode(const char *text)
{
    if (text == NULL)
    {
        return -1;
    }
    if (strcmp(text, "main") == 0)
    {
        return probeModeMain;
    }
    if (strcmp(text, "aggressive") == 0)
    {
        return probeModeAggressive;
    }
    return -1;
}

int cliParseIdentityKind(const char *text)
{
    if (text == NULL)
    {
        return -1;
    }
    if (strcmp(text, "auto") == 0)
    {
        return 0;
    }
    if (strcmp(text, "ipv4") == 0)
    {
        return identityIpv4;
    }
    if (strcmp(text, "fqdn") == 0)
    {
        return identityFqdn;
    }
    if (strcmp(text, "userfqdn") == 0)
    {
        return identityUserFqdn;
    }
    return -1;
}

int cliSetIdentity(struct probeConfig *config, const char *identity, int identityKind)
{
    if (identity == NULL)
    {
        return -1;
    }
    if (identityKind == identityIpv4)
    {
        uint8_t bytes[4];
        if (inet_pton(AF_INET, identity, bytes) != 1)
        {
            return -1;
        }
        config->idType = identityIpv4;
        config->idProtocol = 17;
        config->idPort = 500;
        memcpy(config->idData, bytes, 4);
        config->idLength = 4;
        return 0;
    }
    int kind = identityKind;
    if (kind == 0)
    {
        kind = (strchr(identity, '@') != NULL) ? identityUserFqdn : identityFqdn;
    }
    if (kind != identityFqdn && kind != identityUserFqdn)
    {
        return -1;
    }
    size_t length = strlen(identity);
    if (length > PROBEIDCAP)
    {
        return -1;
    }
    config->idType = (uint8_t)kind;
    config->idProtocol = 0;
    config->idPort = 0;
    memcpy(config->idData, identity, length);
    config->idLength = length;
    return 0;
}

int cliBuildPacket(const struct cliBuildSpec *spec, struct probeConfig *config, uint8_t *out, size_t size, size_t *length)
{
    memset(config, 0, sizeof *config);
    snprintf(config->target, sizeof config->target, "offline");
    if (spec->mode != probeModeMain && spec->mode != probeModeAggressive)
    {
        return probeErrBuild;
    }
    config->mode = spec->mode;
    if (cliParseProposal(spec->proposalSpec, &config->proposal) != 0)
    {
        return probeErrBuild;
    }
    if (spec->spipHex != NULL)
    {
        size_t got = 0;
        if (cliParseHex(spec->spipHex, config->initiatorCookie, 8, &got) != 0 || got != 8)
        {
            return probeErrBuild;
        }
    }
    else
    {
        isakmpRandom(config->initiatorCookie, 8);
    }
    if (spec->cookieHex != NULL)
    {
        size_t got = 0;
        if (cliParseHex(spec->cookieHex, config->responderCookie, 8, &got) != 0 || got != 8)
        {
            return probeErrBuild;
        }
    }
    if (cliSetIdentity(config, spec->identity != NULL ? spec->identity : "victim@target", spec->identityKind) != 0)
    {
        return probeErrBuild;
    }
    if (spec->keHex != NULL)
    {
        size_t got = 0;
        if (cliParseHex(spec->keHex, config->keyExchange, PROBEKECAP, &got) != 0 || got == 0)
        {
            return probeErrBuild;
        }
        config->keyExchangeLength = got;
    }
    else
    {
        config->keyExchangeLength = 16;
        isakmpRandom(config->keyExchange, 16);
    }
    if (spec->mode == probeModeAggressive)
    {
        return probeBuildAggressive(config, out, size, length);
    }
    return probeBuildMain(config, out, size, length);
}

int cliSummarize(const uint8_t *packet, size_t length, int json, char *out, size_t size)
{
    struct isakmpHeader header;
    if (isakmpParseHeader(packet, length, &header) != 0)
    {
        return -1;
    }
    struct parsedPayload payloads[32];
    int count = isakmpParsePayloads(packet, length, payloads, 32);
    if (count < 0)
    {
        return -1;
    }
    if (json)
    {
        return outputSummaryJson(&header, payloads, count, out, size);
    }
    return outputSummaryText(&header, payloads, count, out, size);
}

int cliReadHexFile(const char *path, uint8_t *out, size_t size, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL)
    {
        return -1;
    }
    char raw[ISAKMPMAXLEN * 2 + 16];
    size_t readBytes = fread(raw, 1, sizeof raw - 1, file);
    fclose(file);
    char clean[sizeof raw];
    size_t cleanLength = 0;
    for (size_t i = 0; i < readBytes; i++)
    {
        char c = raw[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t')
        {
            continue;
        }
        if (cleanLength >= sizeof clean - 1)
        {
            return -1;
        }
        clean[cleanLength++] = c;
    }
    clean[cleanLength] = 0;
    return cliParseHex(clean, out, size, length);
}
