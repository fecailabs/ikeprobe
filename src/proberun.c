#include <stdio.h>
#include <string.h>
#include "probe.h"

static void copyCapped(const uint8_t *src, size_t srcLength, uint8_t *dst, size_t dstCap, size_t *dstLength)
{
    size_t bounded = srcLength < dstCap ? srcLength : dstCap;
    memcpy(dst, src, bounded);
    *dstLength = bounded;
}

int probeBuildMain(const struct probeConfig *config, uint8_t *out, size_t size, size_t *length)
{
    uint8_t sa[128];
    int saLength = isakmpEncodeSa(&config->proposal, payloadNone, sa, sizeof sa);
    if (saLength < 0)
    {
        return probeErrBuild;
    }
    struct payloadPart parts[1];
    parts[0].type = payloadSa;
    parts[0].data = sa;
    parts[0].length = (size_t)saLength;
    struct isakmpHeader header;
    memset(&header, 0, sizeof header);
    memcpy(header.initiator, config->initiatorCookie, 8);
    memcpy(header.responder, config->responderCookie, 8);
    header.exchange = exchangeIdentityProtect;
    int total = isakmpEncodePacket(&header, parts, 1, out, size);
    if (total < 0)
    {
        return probeErrBuild;
    }
    if (length != NULL)
    {
        *length = (size_t)total;
    }
    return probeOk;
}

int probeBuildAggressive(const struct probeConfig *config, uint8_t *out, size_t size, size_t *length)
{
    uint8_t sa[128];
    uint8_t keyExchange[PROBEKECAP + ISAKMPGENLEN];
    uint8_t identity[PROBEIDCAP + 8];
    int saLength = isakmpEncodeSa(&config->proposal, payloadKeyExchange, sa, sizeof sa);
    if (saLength < 0 || config->keyExchangeLength == 0 || config->keyExchangeLength > PROBEKECAP || config->idLength > PROBEIDCAP)
    {
        return probeErrBuild;
    }
    int keLength = isakmpEncodeSimple(payloadKeyExchange, payloadIdentity, config->keyExchange, config->keyExchangeLength, keyExchange, sizeof keyExchange);
    if (keLength < 0)
    {
        return probeErrBuild;
    }
    int idLength = isakmpEncodeId(payloadNone, config->idType, config->idProtocol, config->idPort, config->idData, config->idLength, identity, sizeof identity);
    if (idLength < 0)
    {
        return probeErrBuild;
    }
    struct payloadPart parts[3];
    parts[0].type = payloadSa;
    parts[0].data = sa;
    parts[0].length = (size_t)saLength;
    parts[1].type = payloadKeyExchange;
    parts[1].data = keyExchange;
    parts[1].length = (size_t)keLength;
    parts[2].type = payloadIdentity;
    parts[2].data = identity;
    parts[2].length = (size_t)idLength;
    struct isakmpHeader header;
    memset(&header, 0, sizeof header);
    memcpy(header.initiator, config->initiatorCookie, 8);
    memcpy(header.responder, config->responderCookie, 8);
    header.exchange = exchangeAggressive;
    int total = isakmpEncodePacket(&header, parts, 3, out, size);
    if (total < 0)
    {
        return probeErrBuild;
    }
    if (length != NULL)
    {
        *length = (size_t)total;
    }
    return probeOk;
}

int probeRun(const struct probeConfig *config, const struct probeTransport *transport, struct probeResult *result)
{
    memset(result, 0, sizeof *result);
    snprintf(result->target, sizeof result->target, "%s", config->target);
    result->mode = config->mode;
    uint8_t request[ISAKMPMAXLEN];
    size_t requestLength = 0;
    int buildStatus = (config->mode == probeModeAggressive) ? probeBuildAggressive(config, request, sizeof request, &requestLength) : probeBuildMain(config, request, sizeof request, &requestLength);
    if (buildStatus != probeOk)
    {
        result->status = buildStatus;
        return buildStatus;
    }
    uint8_t response[ISAKMPMAXLEN];
    size_t responseLength = 0;
    int exchangeStatus = probeExchange(transport, request, requestLength, response, sizeof response, &responseLength, config->timeoutMs, config->retries, &result->attempts);
    if (exchangeStatus != probeOk)
    {
        result->status = exchangeStatus;
        return exchangeStatus;
    }
    if (isakmpParseHeader(response, responseLength, &result->header) != 0)
    {
        result->status = probeErrParse;
        return probeErrParse;
    }
    struct parsedPayload payloads[32];
    int count = isakmpParsePayloads(response, responseLength, payloads, 32);
    if (count < 0)
    {
        result->status = probeErrParse;
        return probeErrParse;
    }
    for (int i = 0; i < count; i++)
    {
        switch (payloads[i].type)
        {
        case payloadSa:
            if (isakmpParseSa(payloads[i].data, payloads[i].length, &result->chosen) == 0)
            {
                result->hasSa = 1;
            }
            break;
        case payloadKeyExchange:
            result->hasKe = 1;
            copyCapped(payloads[i].data, payloads[i].length, result->keData, PROBEKECAP, &result->keLength);
            break;
        case payloadIdentity:
            if (isakmpParseId(payloads[i].data, payloads[i].length, &result->idType, &result->idProtocol, &result->idPort) == 0)
            {
                result->hasId = 1;
                copyCapped(payloads[i].data + 4, payloads[i].length - 4, result->idData, PROBEIDCAP, &result->idLength);
            }
            break;
        case payloadNonce:
            result->hasNonce = 1;
            copyCapped(payloads[i].data, payloads[i].length, result->nonceData, PROBENONCECAP, &result->nonceLength);
            break;
        case payloadVendor:
            if (result->vidCount < PROBEVIDCAP)
            {
                uint8_t index = (uint8_t)result->vidCount;
                copyCapped(payloads[i].data, payloads[i].length, result->vidData[index], PROBEVIDLENMAX, &result->vidLengths[index]);
                result->vidNames[index] = probeVendorMatch(result->vidData[index], result->vidLengths[index]);
                result->vidCount++;
            }
            break;
        default:
            break;
        }
    }
    result->status = probeOk;
    return probeOk;
}

