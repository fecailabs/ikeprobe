#ifndef TESTSH
#define TESTSH

#include <stddef.h>
#include <stdint.h>

extern int testChecks;
extern int testFailures;

void testCheck(int condition, const char *label);
void testCheckInt(long actual, long expected, const char *label);
void testCheckStr(const char *actual, const char *expected, const char *label);
void testCheckBytes(const uint8_t *actual, const uint8_t *expected, size_t length, const char *label);
void testCheckHex(const uint8_t *actual, const char *expectedHex, const char *label);
int testHexDecode(const char *hex, uint8_t *out, size_t size, size_t *length);
void testSummary(void);
void runPacketTests(void);
void runParseTests(void);
void runTransportTests(void);
void runOutputTests(void);
void runCliTests(void);
extern const char testAggressiveHex[];
extern const char testMainHex[];
extern const char testResponseHex[];

#endif
