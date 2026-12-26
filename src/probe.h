#ifndef PROBEH
#define PROBEH

#include <stddef.h>
#include <stdint.h>
#include "isakmp.h"

#define PROBEKECAP 512
#define PROBENONCECAP 64
#define PROBEIDCAP 256
#define PROBEVIDCAP 8
#define PROBEVIDLENMAX 64
#define PROBETARGETCAP 256
#define PROBEDEFAULTTIMEOUT 2000
#define PROBEDEFAULTRETRIES 2

enum probeMode
{
    probeModeMain = 2,
    probeModeAggressive = 4
};

enum probeStatus
{
    probeOk = 0,
    probeErrTimeout,
    probeErrNetwork,
    probeErrParse,
    probeErrBuild
};

struct probeTransport
{
    int fd;
    int (*send)(int fd, const uint8_t *data, size_t length);
    int (*recv)(int fd, uint8_t *data, size_t size, int timeoutMs, size_t *received);
};

struct probeConfig
{
    int mode;
    int port;
    int timeoutMs;
    int retries;
    char target[PROBETARGETCAP];
    struct saProposal proposal;
    uint8_t initiatorCookie[8];
    uint8_t responderCookie[8];
    uint8_t idType;
    uint8_t idProtocol;
    uint16_t idPort;
    uint8_t idData[PROBEIDCAP];
    size_t idLength;
    uint8_t keyExchange[PROBEKECAP];
    size_t keyExchangeLength;
    uint8_t nonce[PROBENONCECAP];
    size_t nonceLength;
};

struct probeResult
{
    char target[PROBETARGETCAP];
    int mode;
    int attempts;
    int status;
    struct isakmpHeader header;
    int hasSa;
    struct saProposal chosen;
    int hasKe;
    size_t keLength;
    uint8_t keData[PROBEKECAP];
    int hasNonce;
    size_t nonceLength;
    uint8_t nonceData[PROBENONCECAP];
    int hasId;
    uint8_t idType;
    uint8_t idProtocol;
    uint16_t idPort;
    size_t idLength;
    uint8_t idData[PROBEIDCAP];
    int vidCount;
    size_t vidLengths[PROBEVIDCAP];
    uint8_t vidData[PROBEVIDCAP][PROBEVIDLENMAX];
    const char *vidNames[PROBEVIDCAP];
};

struct vendorSignature
{
    const char *name;
    const uint8_t *bytes;
    size_t length;
};

const struct vendorSignature *probeVendorTable(size_t *count);
const char *probeVendorMatch(const uint8_t *data, size_t length);
int probeUdpConnect(const char *host, int port, struct probeTransport *transport);
int probeUdpBind(int port);
int probeUdpSend(int fd, const uint8_t *data, size_t length);
int probeUdpRecv(int fd, uint8_t *data, size_t size, int timeoutMs, size_t *received);
void probeUdpClose(int fd);
int probeExchange(const struct probeTransport *transport, const uint8_t *request, size_t requestLength, uint8_t *response, size_t responseSize, size_t *responseLength, int timeoutMs, int retries, int *attempts);
int probeBuildMain(const struct probeConfig *config, uint8_t *out, size_t size, size_t *length);
int probeBuildAggressive(const struct probeConfig *config, uint8_t *out, size_t size, size_t *length);
int probeRun(const struct probeConfig *config, const struct probeTransport *transport, struct probeResult *result);
const char *probeStatusName(int status);

#endif
