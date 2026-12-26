#include <stdio.h>
#include <string.h>
#include <time.h>
#include "isakmp.h"

uint16_t isakmpLoad16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | (uint16_t)bytes[1]);
}

uint32_t isakmpLoad32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) | ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

void isakmpStore16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

void isakmpStore32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)value;
}

static uint32_t randomState = 0;

static void randomSeed(void)
{
    if (randomState == 0)
    {
        randomState = (uint32_t)time(NULL) ^ ((uint32_t)clock() << 17) ^ 0x9e3779b9u;
    }
}

static uint8_t randomNext(void)
{
    randomSeed();
    randomState = randomState * 1664525u + 1013904223u;
    return (uint8_t)(randomState >> 24);
}

void isakmpRandom(uint8_t *out, size_t count)
{
    FILE *urandom = fopen("/dev/urandom", "rb");
    if (urandom != NULL)
    {
        size_t got = fread(out, 1, count, urandom);
        fclose(urandom);
        if (got == count)
        {
            return;
        }
    }
    for (size_t i = 0; i < count; i++)
    {
        out[i] = randomNext();
    }
}

int isakmpEncodeHeader(const struct isakmpHeader *header, uint8_t *out, size_t size)
{
    if (size < ISAKMPHDRLEN)
    {
        return -1;
    }
    memcpy(out, header->initiator, 8);
    memcpy(out + 8, header->responder, 8);
    out[16] = header->nextPayload;
    out[17] = header->version;
    out[18] = header->exchange;
    out[19] = header->flags;
    isakmpStore32(out + 20, header->messageId);
    isakmpStore32(out + 24, header->length);
    return ISAKMPHDRLEN;
}

int isakmpEncodePacket(const struct isakmpHeader *header, const struct payloadPart *parts, size_t count, uint8_t *out, size_t size)
{
    size_t total = ISAKMPHDRLEN;
    for (size_t i = 0; i < count; i++)
    {
        if (parts[i].length < ISAKMPGENLEN)
        {
            return -1;
        }
        total += parts[i].length;
    }
    if (total > ISAKMPMAXLEN || total > size)
    {
        return -1;
    }
    size_t offset = ISAKMPHDRLEN;
    for (size_t i = 0; i < count; i++)
    {
        memcpy(out + offset, parts[i].data, parts[i].length);
        uint8_t next = (i + 1 < count) ? parts[i + 1].type : payloadNone;
        out[offset] = next;
        offset += parts[i].length;
    }
    struct isakmpHeader built = *header;
    built.nextPayload = (count > 0) ? parts[0].type : payloadNone;
    built.version = ISAKMPVERSION;
    built.length = (uint32_t)total;
    isakmpEncodeHeader(&built, out, size);
    return (int)total;
}

int isakmpEncodeAttributes(const struct saProposal *proposal, uint8_t *out, size_t size)
{
    size_t used = 0;
    if (size < 16)
    {
        return -1;
    }
    isakmpStore16(out + used, (uint16_t)(0x8000u | attrEncryption));
    isakmpStore16(out + used + 2, proposal->encryption);
    used += 4;
    isakmpStore16(out + used, (uint16_t)(0x8000u | attrHashAlgorithm));
    isakmpStore16(out + used + 2, proposal->hash);
    used += 4;
    isakmpStore16(out + used, (uint16_t)(0x8000u | attrAuthenticationMethod));
    isakmpStore16(out + used + 2, proposal->authentication);
    used += 4;
    isakmpStore16(out + used, (uint16_t)(0x8000u | attrGroupDescription));
    isakmpStore16(out + used + 2, proposal->group);
    used += 4;
    if (proposal->lifeSeconds > 0)
    {
        if (size < used + 16)
        {
            return -1;
        }
        isakmpStore16(out + used, (uint16_t)(0x8000u | attrLifeType));
        isakmpStore16(out + used + 2, lifeSeconds);
        used += 4;
        isakmpStore16(out + used, attrLifeDuration);
        isakmpStore16(out + used + 2, 4);
        isakmpStore32(out + used + 4, proposal->lifeSeconds);
        used += 8;
    }
    return (int)used;
}

int isakmpEncodeSa(const struct saProposal *proposal, uint8_t next, uint8_t *out, size_t size)
{
    uint8_t attrs[32];
    int attrsLength = isakmpEncodeAttributes(proposal, attrs, sizeof attrs);
    if (attrsLength < 0)
    {
        return -1;
    }
    size_t transformLength = ISAKMPGENLEN + 4 + (size_t)attrsLength;
    size_t proposalLength = ISAKMPGENLEN + 4 + transformLength;
    size_t saLength = ISAKMPGENLEN + 8 + proposalLength;
    if (saLength > size)
    {
        return -1;
    }
    isakmpStore16(out + 2, (uint16_t)saLength);
    out[0] = next;
    out[1] = 0;
    isakmpStore32(out + 4, 1);
    isakmpStore32(out + 8, 1);
    out[12] = 0;
    out[13] = 0;
    isakmpStore16(out + 14, (uint16_t)proposalLength);
    out[16] = 1;
    out[17] = 1;
    out[18] = 0;
    out[19] = 1;
    out[20] = 0;
    out[21] = 0;
    isakmpStore16(out + 22, (uint16_t)transformLength);
    out[24] = 1;
    out[25] = 1;
    out[26] = 0;
    out[27] = 0;
    memcpy(out + 28, attrs, (size_t)attrsLength);
    return (int)saLength;
}

int isakmpEncodeSimple(uint8_t type, uint8_t next, const uint8_t *body, size_t bodyLength, uint8_t *out, size_t size)
{
    (void)type;
    size_t total = ISAKMPGENLEN + bodyLength;
    if (total > size)
    {
        return -1;
    }
    out[0] = next;
    out[1] = 0;
    isakmpStore16(out + 2, (uint16_t)total);
    memcpy(out + ISAKMPGENLEN, body, bodyLength);
    return (int)total;
}

int isakmpEncodeId(uint8_t next, uint8_t idType, uint8_t protocol, uint16_t port, const uint8_t *idData, size_t idLength, uint8_t *out, size_t size)
{
    uint8_t body[ISAKMPMAXLEN];
    if (idLength + 4 > sizeof body)
    {
        return -1;
    }
    body[0] = idType;
    body[1] = protocol;
    isakmpStore16(body + 2, port);
    memcpy(body + 4, idData, idLength);
    return isakmpEncodeSimple(payloadIdentity, next, body, idLength + 4, out, size);
}

int isakmpParseHeader(const uint8_t *data, size_t length, struct isakmpHeader *out)
{
    if (length < ISAKMPHDRLEN)
    {
        return -1;
    }
    memcpy(out->initiator, data, 8);
    memcpy(out->responder, data + 8, 8);
    out->nextPayload = data[16];
    out->version = data[17];
    out->exchange = data[18];
    out->flags = data[19];
    out->messageId = isakmpLoad32(data + 20);
    out->length = isakmpLoad32(data + 24);
    return 0;
}

int isakmpParsePayloads(const uint8_t *data, size_t length, struct parsedPayload *out, size_t maxCount)
{
    if (length < ISAKMPHDRLEN)
    {
        return -1;
    }
    uint8_t next = data[16];
    size_t offset = ISAKMPHDRLEN;
    int count = 0;
    while (next != payloadNone)
    {
        if ((size_t)count >= maxCount)
        {
            return -2;
        }
        if (offset + ISAKMPGENLEN > length)
        {
            return -1;
        }
        uint16_t payloadLength = isakmpLoad16(data + offset + 2);
        if (payloadLength < ISAKMPGENLEN || offset + payloadLength > length)
        {
            return -1;
        }
        out[count].type = next;
        out[count].data = data + offset + ISAKMPGENLEN;
        out[count].length = (uint16_t)(payloadLength - ISAKMPGENLEN);
        count++;
        next = data[offset];
        offset += payloadLength;
    }
    return count;
}

static int parseAttributes(const uint8_t *data, size_t length, struct saProposal *out)
{
    size_t offset = 0;
    while (offset + 4 <= length)
    {
        uint16_t attribute = isakmpLoad16(data + offset);
        uint16_t kind = attribute & 0x7fffu;
        if ((attribute & 0x8000u) != 0)
        {
            uint16_t value = isakmpLoad16(data + offset + 2);
            switch (kind)
            {
            case attrEncryption:
                out->encryption = (uint8_t)value;
                break;
            case attrHashAlgorithm:
                out->hash = (uint8_t)value;
                break;
            case attrAuthenticationMethod:
                out->authentication = (uint8_t)value;
                break;
            case attrGroupDescription:
                out->group = (uint8_t)value;
                break;
            default:
                break;
            }
            offset += 4;
        }
        else
        {
            uint16_t valueLength = isakmpLoad16(data + offset + 2);
            if (valueLength > length - offset - 4)
            {
                return -1;
            }
            if (kind == attrLifeDuration && valueLength == 4)
            {
                out->lifeSeconds = isakmpLoad32(data + offset + 4);
            }
            offset += 4 + valueLength;
        }
    }
    return (offset == length) ? 0 : -1;
}

int isakmpParseSa(const uint8_t *data, size_t length, struct saProposal *out)
{
    if (length < 8)
    {
        return -1;
    }
    if (data[0] != 0 || data[1] != 0 || data[2] != 0 || data[3] != 1)
    {
        return -1;
    }
    if (isakmpLoad32(data + 4) != 1)
    {
        return -1;
    }
    memset(out, 0, sizeof *out);
    size_t offset = 8;
    while (offset + ISAKMPGENLEN + 4 <= length)
    {
        if (data[offset] != payloadNone && data[offset] != payloadProposal)
        {
            return -1;
        }
        uint16_t proposalLength = isakmpLoad16(data + offset + 2);
        if (proposalLength < 12 || offset + proposalLength > length)
        {
            return -1;
        }
        if (data[offset + 5] != 1)
        {
            return -1;
        }
        uint8_t transformCount = data[offset + 7];
        size_t transformOffset = offset + ISAKMPGENLEN + 4;
        size_t proposalEnd = offset + proposalLength;
        for (uint8_t t = 0; t < transformCount; t++)
        {
            if (transformOffset + ISAKMPGENLEN + 4 > proposalEnd)
            {
                return -1;
            }
            uint16_t transformLength = isakmpLoad16(data + transformOffset + 2);
            if (transformLength < 8 || transformOffset + transformLength > proposalEnd)
            {
                return -1;
            }
            if (data[transformOffset + 5] != 1)
            {
                return -1;
            }
            if (parseAttributes(data + transformOffset + ISAKMPGENLEN + 4, transformLength - ISAKMPGENLEN - 4, out) != 0)
            {
                return -1;
            }
            transformOffset += transformLength;
        }
        offset += proposalLength;
    }
    return (offset == length) ? 0 : -1;
}

int isakmpParseId(const uint8_t *data, size_t length, uint8_t *idType, uint8_t *protocol, uint16_t *port)
{
    if (length < 4)
    {
        return -1;
    }
    *idType = data[0];
    *protocol = data[1];
    *port = isakmpLoad16(data + 2);
    return 0;
}

struct valueName
{
    uint8_t value;
    const char *name;
};

static const struct valueName payloadNames[] = {
    {payloadSa, "sa"},
    {payloadProposal, "proposal"},
    {payloadTransform, "transform"},
    {payloadKeyExchange, "keyExchange"},
    {payloadIdentity, "identity"},
    {payloadCertificate, "certificate"},
    {payloadCertificateRequest, "certificateRequest"},
    {payloadHash, "hash"},
    {payloadSignature, "signature"},
    {payloadNonce, "nonce"},
    {payloadNotify, "notify"},
    {payloadDelete, "delete"},
    {payloadVendor, "vendor"},
    {0, NULL}
};

static const struct valueName exchangeNames[] = {
    {exchangeNone, "none"},
    {exchangeIdentityProtect, "identityProtect"},
    {exchangeAggressive, "aggressive"},
    {0, NULL}
};

static const struct valueName encryptionNames[] = {
    {encDes, "des"},
    {enc3des, "3des"},
    {encAes, "aes"},
    {0, NULL}
};

static const struct valueName hashNames[] = {
    {hashMd5, "md5"},
    {hashSha1, "sha1"},
    {0, NULL}
};

static const struct valueName authNames[] = {
    {authPsk, "psk"},
    {authSignature, "signature"},
    {0, NULL}
};

static const struct valueName groupNames[] = {
    {groupModp768, "modp768"},
    {groupModp1024, "modp1024"},
    {groupModp1536, "modp1536"},
    {groupModp2048, "modp2048"},
    {0, NULL}
};

static const struct valueName identityNames[] = {
    {identityIpv4, "ipv4"},
    {identityFqdn, "fqdn"},
    {identityUserFqdn, "userFqdn"},
    {0, NULL}
};

static const char *lookupName(const struct valueName *table, uint8_t value, const char *fallback)
{
    for (size_t i = 0; table[i].name != NULL; i++)
    {
        if (table[i].value == value)
        {
            return table[i].name;
        }
    }
    return fallback;
}

const char *isakmpPayloadName(uint8_t type)
{
    return lookupName(payloadNames, type, "unknown");
}

const char *isakmpExchangeName(uint8_t exchange)
{
    return lookupName(exchangeNames, exchange, "unknown");
}

const char *isakmpEncryptionName(uint8_t value)
{
    return lookupName(encryptionNames, value, "unknown");
}

const char *isakmpHashName(uint8_t value)
{
    return lookupName(hashNames, value, "unknown");
}

const char *isakmpAuthName(uint8_t value)
{
    return lookupName(authNames, value, "unknown");
}

const char *isakmpGroupName(uint8_t value)
{
    return lookupName(groupNames, value, "unknown");
}

const char *isakmpIdentityName(uint8_t type)
{
    return lookupName(identityNames, type, "unknown");
}
