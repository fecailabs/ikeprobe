#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "output.h"

struct outWriter
{
    char *base;
    size_t size;
    size_t pos;
    int ok;
};

static void outStart(struct outWriter *w, char *base, size_t size)
{
    w->base = base;
    w->size = size;
    w->pos = 0;
    w->ok = 1;
    if (size > 0)
    {
        base[0] = 0;
    }
}

static void outAdd(struct outWriter *w, const char *fmt, ...)
{
    if (!w->ok)
    {
        return;
    }
    if (w->pos >= w->size)
    {
        w->ok = 0;
        return;
    }
    va_list args;
    va_start(args, fmt);
    int written = vsnprintf(w->base + w->pos, w->size - w->pos, fmt, args);
    va_end(args);
    if (written < 0 || (size_t)written >= w->size - w->pos)
    {
        w->ok = 0;
        return;
    }
    w->pos += (size_t)written;
}

static void outHex(struct outWriter *w, const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length; i++)
    {
        outAdd(w, "%02x", data[i]);
    }
}

static void outJsonHex(struct outWriter *w, const uint8_t *data, size_t length)
{
    outAdd(w, "\"");
    outHex(w, data, length);
    outAdd(w, "\"");
}

static void outJsonString(struct outWriter *w, const char *text)
{
    outAdd(w, "\"");
    for (const char *p = text; *p != 0; p++)
    {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\')
        {
            outAdd(w, "\\%c", c);
        }
        else if (c < 0x20 || c >= 0x7f)
        {
            outAdd(w, "\\u%04x", c);
        }
        else
        {
            outAdd(w, "%c", c);
        }
    }
    outAdd(w, "\"");
}

static void outIdText(const struct probeResult *result, char *buffer, size_t size)
{
    if (result->idType == identityIpv4 && result->idLength == 4)
    {
        snprintf(buffer, size, "%u.%u.%u.%u", result->idData[0], result->idData[1], result->idData[2], result->idData[3]);
        return;
    }
    size_t i = 0;
    for (; i < result->idLength && i + 1 < size; i++)
    {
        unsigned char c = result->idData[i];
        buffer[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
    }
    buffer[i] = 0;
}

static const char *modeName(int mode)
{
    return (mode == probeModeAggressive) ? "aggressive" : "main";
}

int outputProbeText(const struct probeResult *result, char *out, size_t size)
{
    struct outWriter w;
    outStart(&w, out, size);
    outAdd(&w, "target: %s\n", result->target);
    outAdd(&w, "mode: %s\n", modeName(result->mode));
    outAdd(&w, "status: %s\n", probeStatusName(result->status));
    outAdd(&w, "attempts: %d\n", result->attempts);
    outAdd(&w, "initiator cookie: ");
    outHex(&w, result->header.initiator, 8);
    outAdd(&w, "\nresponder cookie: ");
    outHex(&w, result->header.responder, 8);
    outAdd(&w, "\n");
    if (result->hasSa)
    {
        outAdd(&w, "chosen proposal: encryption=%s hash=%s authentication=%s group=%s\n", isakmpEncryptionName(result->chosen.encryption), isakmpHashName(result->chosen.hash), isakmpAuthName(result->chosen.authentication), isakmpGroupName(result->chosen.group));
        if (result->chosen.lifeSeconds > 0)
        {
            outAdd(&w, "life seconds: %lu\n", (unsigned long)result->chosen.lifeSeconds);
        }
    }
    if (result->hasKe)
    {
        outAdd(&w, "key exchange: %zu bytes ", result->keLength);
        outHex(&w, result->keData, result->keLength);
        outAdd(&w, "\n");
    }
    if (result->hasNonce)
    {
        outAdd(&w, "nonce: %zu bytes ", result->nonceLength);
        outHex(&w, result->nonceData, result->nonceLength);
        outAdd(&w, "\n");
    }
    if (result->hasId)
    {
        char identity[PROBEIDCAP + 1];
        outIdText(result, identity, sizeof identity);
        outAdd(&w, "identity: %s %s\n", isakmpIdentityName(result->idType), identity);
    }
    if (result->vidCount > 0)
    {
        outAdd(&w, "vendor ids:\n");
        for (int i = 0; i < result->vidCount; i++)
        {
            outAdd(&w, "  %d: %s ", i, result->vidNames[i] != NULL ? result->vidNames[i] : "unknown");
            outHex(&w, result->vidData[i], result->vidLengths[i]);
            outAdd(&w, "\n");
        }
    }
    outAdd(&w, "note: capture material supports offline psk processing; no psk hash is computed\n");
    return w.ok ? 0 : -1;
}

int outputProbeJson(const struct probeResult *result, char *out, size_t size)
{
    struct outWriter w;
    outStart(&w, out, size);
    outAdd(&w, "{\"target\":");
    outJsonString(&w, result->target);
    outAdd(&w, ",\"mode\":\"%s\",\"status\":\"%s\",\"attempts\":%d,\"exchange\":\"%s\"", modeName(result->mode), probeStatusName(result->status), result->attempts, isakmpExchangeName(result->header.exchange));
    outAdd(&w, ",\"initiatorCookie\":");
    outJsonHex(&w, result->header.initiator, 8);
    outAdd(&w, ",\"responderCookie\":");
    outJsonHex(&w, result->header.responder, 8);
    if (result->hasSa)
    {
        outAdd(&w, ",\"proposal\":{\"encryption\":\"%s\",\"hash\":\"%s\",\"authentication\":\"%s\",\"group\":\"%s\",\"lifeSeconds\":%lu}", isakmpEncryptionName(result->chosen.encryption), isakmpHashName(result->chosen.hash), isakmpAuthName(result->chosen.authentication), isakmpGroupName(result->chosen.group), (unsigned long)result->chosen.lifeSeconds);
    }
    if (result->hasKe)
    {
        outAdd(&w, ",\"keyExchange\":{\"length\":%zu,\"bytes\":", result->keLength);
        outJsonHex(&w, result->keData, result->keLength);
        outAdd(&w, "}");
    }
    if (result->hasNonce)
    {
        outAdd(&w, ",\"nonce\":{\"length\":%zu,\"bytes\":", result->nonceLength);
        outJsonHex(&w, result->nonceData, result->nonceLength);
        outAdd(&w, "}");
    }
    if (result->hasId)
    {
        char identity[PROBEIDCAP + 1];
        outIdText(result, identity, sizeof identity);
        outAdd(&w, ",\"identity\":{\"type\":\"%s\",\"protocol\":%u,\"port\":%u,\"value\":", isakmpIdentityName(result->idType), result->idProtocol, result->idPort);
        outJsonString(&w, identity);
        outAdd(&w, "}");
    }
    outAdd(&w, ",\"vendors\":[");
    for (int i = 0; i < result->vidCount; i++)
    {
        if (i > 0)
        {
            outAdd(&w, ",");
        }
        outAdd(&w, "{\"name\":");
        if (result->vidNames[i] != NULL)
        {
            outJsonString(&w, result->vidNames[i]);
        }
        else
        {
            outAdd(&w, "null");
        }
        outAdd(&w, ",\"bytes\":");
        outJsonHex(&w, result->vidData[i], result->vidLengths[i]);
        outAdd(&w, "}");
    }
    outAdd(&w, "]}");
    return w.ok ? 0 : -1;
}

int outputSummaryText(const struct isakmpHeader *header, const struct parsedPayload *payloads, int count, char *out, size_t size)
{
    struct outWriter w;
    outStart(&w, out, size);
    outAdd(&w, "exchange: %s\n", isakmpExchangeName(header->exchange));
    outAdd(&w, "message id: %08x\n", (unsigned)header->messageId);
    outAdd(&w, "length: %u\n", (unsigned)header->length);
    outAdd(&w, "initiator cookie: ");
    outHex(&w, header->initiator, 8);
    outAdd(&w, "\nresponder cookie: ");
    outHex(&w, header->responder, 8);
    outAdd(&w, "\npayloads:");
    int vendorSeen = 0;
    for (int i = 0; i < count; i++)
    {
        outAdd(&w, " %s(%u)", isakmpPayloadName(payloads[i].type), (unsigned)payloads[i].length);
        if (payloads[i].type == payloadVendor)
        {
            vendorSeen++;
        }
    }
    outAdd(&w, "\n");
    if (vendorSeen > 0)
    {
        outAdd(&w, "vendor ids:\n");
        int index = 0;
        for (int i = 0; i < count; i++)
        {
            if (payloads[i].type != payloadVendor)
            {
                continue;
            }
            outAdd(&w, "  %d: %s ", index, probeVendorMatch(payloads[i].data, payloads[i].length) != NULL ? probeVendorMatch(payloads[i].data, payloads[i].length) : "unknown");
            outHex(&w, payloads[i].data, payloads[i].length);
            outAdd(&w, "\n");
            index++;
        }
    }
    return w.ok ? 0 : -1;
}

int outputSummaryJson(const struct isakmpHeader *header, const struct parsedPayload *payloads, int count, char *out, size_t size)
{
    struct outWriter w;
    outStart(&w, out, size);
    outAdd(&w, "{\"exchange\":\"%s\",\"messageId\":\"%08x\",\"length\":%u,\"initiatorCookie\":", isakmpExchangeName(header->exchange), (unsigned)header->messageId, (unsigned)header->length);
    outJsonHex(&w, header->initiator, 8);
    outAdd(&w, ",\"responderCookie\":");
    outJsonHex(&w, header->responder, 8);
    outAdd(&w, ",\"payloads\":[");
    for (int i = 0; i < count; i++)
    {
        if (i > 0)
        {
            outAdd(&w, ",");
        }
        outAdd(&w, "{\"type\":\"%s\",\"length\":%u}", isakmpPayloadName(payloads[i].type), (unsigned)payloads[i].length);
    }
    outAdd(&w, "],\"vendors\":[");
    int index = 0;
    for (int i = 0; i < count; i++)
    {
        if (payloads[i].type != payloadVendor)
        {
            continue;
        }
        if (index > 0)
        {
            outAdd(&w, ",");
        }
        const char *name = probeVendorMatch(payloads[i].data, payloads[i].length);
        outAdd(&w, "{\"name\":");
        if (name != NULL)
        {
            outJsonString(&w, name);
        }
        else
        {
            outAdd(&w, "null");
        }
        outAdd(&w, ",\"bytes\":");
        outJsonHex(&w, payloads[i].data, payloads[i].length);
        outAdd(&w, "}");
        index++;
    }
    outAdd(&w, "]}");
    return w.ok ? 0 : -1;
}

int outputVendorsText(char *out, size_t size)
{
    struct outWriter w;
    outStart(&w, out, size);
    size_t count = 0;
    const struct vendorSignature *table = probeVendorTable(&count);
    outAdd(&w, "vendor signatures: %zu\n", count);
    for (size_t i = 0; i < count; i++)
    {
        outAdd(&w, "  %zu: %s ", i, table[i].name);
        outHex(&w, table[i].bytes, table[i].length);
        outAdd(&w, " (%zu bytes)\n", table[i].length);
    }
    return w.ok ? 0 : -1;
}
