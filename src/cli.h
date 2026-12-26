#ifndef CLIH
#define CLIH

#include <stddef.h>
#include <stdint.h>
#include "isakmp.h"
#include "probe.h"

struct cliBuildSpec
{
    int mode;
    const char *identity;
    int identityKind;
    const char *spipHex;
    const char *cookieHex;
    const char *keHex;
    const char *proposalSpec;
};

int cliParseHex(const char *text, uint8_t *out, size_t size, size_t *length);
void cliHexEncode(const uint8_t *data, size_t length, char *out, size_t size);
int cliParseProposal(const char *spec, struct saProposal *proposal);
int cliParseMode(const char *text);
int cliParseIdentityKind(const char *text);
int cliSetIdentity(struct probeConfig *config, const char *identity, int identityKind);
int cliBuildPacket(const struct cliBuildSpec *spec, struct probeConfig *config, uint8_t *out, size_t size, size_t *length);
int cliSummarize(const uint8_t *packet, size_t length, int json, char *out, size_t size);
int cliReadHexFile(const char *path, uint8_t *out, size_t size, size_t *length);

#endif
