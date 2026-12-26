#ifndef OUTPUTH
#define OUTPUTH

#include <stddef.h>
#include "isakmp.h"
#include "probe.h"

int outputProbeText(const struct probeResult *result, char *out, size_t size);
int outputProbeJson(const struct probeResult *result, char *out, size_t size);
int outputSummaryText(const struct isakmpHeader *header, const struct parsedPayload *payloads, int count, char *out, size_t size);
int outputSummaryJson(const struct isakmpHeader *header, const struct parsedPayload *payloads, int count, char *out, size_t size);
int outputVendorsText(char *out, size_t size);

#endif
