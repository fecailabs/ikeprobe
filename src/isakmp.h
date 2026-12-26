#ifndef ISAKMPH
#define ISAKMPH

#include <stddef.h>
#include <stdint.h>

#define ISAKMPPORT 500
#define ISAKMPVERSION 0x10
#define ISAKMPHDRLEN 28
#define ISAKMPGENLEN 4
#define ISAKMPMAXLEN 8192

enum exchangeType
{
    exchangeNone = 0,
    exchangeIdentityProtect = 2,
    exchangeAggressive = 4
};

enum payloadType
{
    payloadNone = 0,
    payloadSa = 1,
    payloadProposal = 2,
    payloadTransform = 3,
    payloadKeyExchange = 4,
    payloadIdentity = 5,
    payloadCertificate = 6,
    payloadCertificateRequest = 7,
    payloadHash = 8,
    payloadSignature = 9,
    payloadNonce = 10,
    payloadNotify = 11,
    payloadDelete = 12,
    payloadVendor = 13
};

enum attributeClass
{
    attrEncryption = 1,
    attrHashAlgorithm = 2,
    attrAuthenticationMethod = 3,
    attrGroupDescription = 4,
    attrLifeType = 11,
    attrLifeDuration = 12
};

enum cryptoValue
{
    encDes = 1,
    enc3des = 5,
    encAes = 7,
    hashMd5 = 1,
    hashSha1 = 2,
    authPsk = 1,
    authSignature = 2,
    groupModp768 = 1,
    groupModp1024 = 2,
    groupModp1536 = 5,
    groupModp2048 = 14,
    lifeSeconds = 1
};

enum identityType
{
    identityIpv4 = 1,
    identityFqdn = 2,
    identityUserFqdn = 3
};

struct isakmpHeader
{
    uint8_t initiator[8];
    uint8_t responder[8];
    uint8_t nextPayload;
    uint8_t version;
    uint8_t exchange;
    uint8_t flags;
    uint32_t messageId;
    uint32_t length;
};

struct saProposal
{
    uint8_t encryption;
    uint8_t hash;
    uint8_t authentication;
    uint8_t group;
    uint32_t lifeSeconds;
};

struct payloadPart
{
    uint8_t type;
    const uint8_t *data;
    size_t length;
};

struct parsedPayload
{
    uint8_t type;
    const uint8_t *data;
    uint16_t length;
};

uint16_t isakmpLoad16(const uint8_t *bytes);
uint32_t isakmpLoad32(const uint8_t *bytes);
void isakmpStore16(uint8_t *bytes, uint16_t value);
void isakmpStore32(uint8_t *bytes, uint32_t value);
void isakmpRandom(uint8_t *out, size_t count);
int isakmpEncodeHeader(const struct isakmpHeader *header, uint8_t *out, size_t size);
int isakmpEncodePacket(const struct isakmpHeader *header, const struct payloadPart *parts, size_t count, uint8_t *out, size_t size);
int isakmpEncodeAttributes(const struct saProposal *proposal, uint8_t *out, size_t size);
int isakmpEncodeSa(const struct saProposal *proposal, uint8_t next, uint8_t *out, size_t size);
int isakmpEncodeSimple(uint8_t type, uint8_t next, const uint8_t *body, size_t bodyLength, uint8_t *out, size_t size);
int isakmpEncodeId(uint8_t next, uint8_t idType, uint8_t protocol, uint16_t port, const uint8_t *idData, size_t idLength, uint8_t *out, size_t size);
int isakmpParseHeader(const uint8_t *data, size_t length, struct isakmpHeader *out);
int isakmpParsePayloads(const uint8_t *data, size_t length, struct parsedPayload *out, size_t maxCount);
int isakmpParseSa(const uint8_t *data, size_t length, struct saProposal *out);
int isakmpParseId(const uint8_t *data, size_t length, uint8_t *idType, uint8_t *protocol, uint16_t *port);
const char *isakmpPayloadName(uint8_t type);
const char *isakmpExchangeName(uint8_t exchange);
const char *isakmpEncryptionName(uint8_t value);
const char *isakmpHashName(uint8_t value);
const char *isakmpAuthName(uint8_t value);
const char *isakmpGroupName(uint8_t value);
const char *isakmpIdentityName(uint8_t type);

#endif
