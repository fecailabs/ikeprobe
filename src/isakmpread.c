#include <string.h>
#include "isakmp.h"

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

