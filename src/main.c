#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "cli.h"
#include "isakmp.h"
#include "output.h"
#include "probe.h"

static void printUsage(void)
{
    printf("ikeprobe: IKEv1 initiator and aggressive mode PSK capture helper for authorised VPN assessments\n");
    printf("usage:\n");
    printf("  ikeprobe probe --host H [--mode main|aggressive] [--proposal 3des,sha1,group2] [--id user@host] [--idtype auto|ipv4|fqdn|userfqdn] [-p port] [-t ms] [--retries N] [--json]\n");
    printf("  ikeprobe listen [-p port] [--duration seconds] [--json]\n");
    printf("  ikeprobe build --mode aggressive --id user@x --spip 0102030405060708 [--cookie hex] [--ke hex] [--proposal spec]\n");
    printf("  ikeprobe parse -f packet.hex [--json]\n");
    printf("  ikeprobe vids\n");
}

static int flagMatches(const char *arg, const char *longName, const char *shortName)
{
    if (strcmp(arg, longName) == 0)
    {
        return 1;
    }
    return shortName != NULL && strcmp(arg, shortName) == 0;
}

static const char *takeValue(int argc, char **argv, int *index)
{
    if (*index + 1 >= argc)
    {
        return NULL;
    }
    (*index)++;
    return argv[*index];
}

static int takeInt(const char *text, int fallback)
{
    if (text == NULL)
    {
        return fallback;
    }
    int value = 0;
    if (sscanf(text, "%d", &value) != 1)
    {
        return fallback;
    }
    return value;
}

static void prepareConfig(struct probeConfig *config, int mode, const char *target, int port, int timeoutMs, int retries)
{
    memset(config, 0, sizeof *config);
    config->mode = mode;
    config->port = port;
    config->timeoutMs = timeoutMs;
    config->retries = retries;
    snprintf(config->target, sizeof config->target, "%s", target);
    isakmpRandom(config->initiatorCookie, 8);
    config->keyExchangeLength = 16;
    isakmpRandom(config->keyExchange, 16);
}

static int runProbe(int argc, char **argv)
{
    const char *host = NULL;
    const char *modeText = "aggressive";
    const char *proposalSpec = NULL;
    const char *identity = NULL;
    const char *idKindText = "auto";
    int port = ISAKMPPORT;
    int timeoutMs = PROBEDEFAULTTIMEOUT;
    int retries = PROBEDEFAULTRETRIES;
    int json = 0;
    for (int i = 2; i < argc; i++)
    {
        if (flagMatches(argv[i], "--host", NULL))
        {
            host = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--mode", NULL))
        {
            modeText = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--proposal", NULL))
        {
            proposalSpec = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--id", NULL))
        {
            identity = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--idtype", NULL))
        {
            idKindText = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--port", "-p"))
        {
            port = takeInt(takeValue(argc, argv, &i), ISAKMPPORT);
        }
        else if (flagMatches(argv[i], "--timeout", "-t"))
        {
            timeoutMs = takeInt(takeValue(argc, argv, &i), PROBEDEFAULTTIMEOUT);
        }
        else if (flagMatches(argv[i], "--retries", NULL))
        {
            retries = takeInt(takeValue(argc, argv, &i), PROBEDEFAULTRETRIES);
        }
        else if (flagMatches(argv[i], "--json", NULL))
        {
            json = 1;
        }
        else
        {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 1;
        }
    }
    if (host == NULL)
    {
        fprintf(stderr, "probe requires --host\n");
        return 1;
    }
    int mode = cliParseMode(modeText);
    int identityKind = cliParseIdentityKind(idKindText);
    if (mode < 0 || identityKind < 0)
    {
        fprintf(stderr, "invalid mode or idtype\n");
        return 1;
    }
    struct probeConfig config;
    prepareConfig(&config, mode, host, port, timeoutMs, retries);
    if (cliParseProposal(proposalSpec, &config.proposal) != 0)
    {
        fprintf(stderr, "invalid proposal spec\n");
        return 1;
    }
    if (cliSetIdentity(&config, identity != NULL ? identity : "victim@target", identityKind) != 0)
    {
        fprintf(stderr, "invalid identity\n");
        return 1;
    }
    struct probeTransport transport;
    if (probeUdpConnect(host, port, &transport) < 0)
    {
        fprintf(stderr, "cannot open udp socket to %s port %d\n", host, port);
        return 2;
    }
    struct probeResult result;
    int status = probeRun(&config, &transport, &result);
    probeUdpClose(transport.fd);
    char buffer[8192];
    int rendered = json ? outputProbeJson(&result, buffer, sizeof buffer) : outputProbeText(&result, buffer, sizeof buffer);
    if (rendered != 0)
    {
        fprintf(stderr, "output rendering failed\n");
        return 2;
    }
    if (json)
    {
        printf("%s\n", buffer);
    }
    else
    {
        printf("%s", buffer);
    }
    if (status == probeOk)
    {
        return 0;
    }
    if (status == probeErrTimeout)
    {
        return 1;
    }
    return 2;
}

static int runListen(int argc, char **argv)
{
    int port = ISAKMPPORT;
    int duration = 10;
    int json = 0;
    for (int i = 2; i < argc; i++)
    {
        if (flagMatches(argv[i], "--port", "-p"))
        {
            port = takeInt(takeValue(argc, argv, &i), ISAKMPPORT);
        }
        else if (flagMatches(argv[i], "--duration", NULL))
        {
            duration = takeInt(takeValue(argc, argv, &i), 10);
        }
        else if (flagMatches(argv[i], "--json", NULL))
        {
            json = 1;
        }
        else
        {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 1;
        }
    }
    int fd = probeUdpBind(port);
    if (fd < 0)
    {
        fprintf(stderr, "cannot bind udp port %d (use a higher port or run privileged)\n", port);
        return 2;
    }
    printf("listening on udp port %d for %d seconds\n", port, duration);
    fflush(stdout);
    time_t deadline = time(NULL) + duration;
    uint8_t packet[ISAKMPMAXLEN];
    char buffer[8192];
    while (time(NULL) < deadline)
    {
        struct pollfd descriptor;
        descriptor.fd = fd;
        descriptor.events = POLLIN;
        descriptor.revents = 0;
        int ready = poll(&descriptor, 1, 400);
        if (ready <= 0)
        {
            continue;
        }
        ssize_t received = recv(fd, packet, sizeof packet, 0);
        if (received < ISAKMPHDRLEN)
        {
            fprintf(stderr, "short packet (%zd bytes) ignored\n", received);
            continue;
        }
        if (cliSummarize(packet, (size_t)received, json, buffer, sizeof buffer) != 0)
        {
            fprintf(stderr, "malformed isakmp packet (%zd bytes) ignored\n", received);
            continue;
        }
        printf("%s\n", buffer);
        fflush(stdout);
    }
    close(fd);
    return 0;
}

static int runBuild(int argc, char **argv)
{
    struct cliBuildSpec spec;
    memset(&spec, 0, sizeof spec);
    spec.mode = probeModeAggressive;
    for (int i = 2; i < argc; i++)
    {
        if (flagMatches(argv[i], "--mode", NULL))
        {
            spec.mode = cliParseMode(takeValue(argc, argv, &i));
        }
        else if (flagMatches(argv[i], "--id", NULL))
        {
            spec.identity = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--idtype", NULL))
        {
            spec.identityKind = cliParseIdentityKind(takeValue(argc, argv, &i));
        }
        else if (flagMatches(argv[i], "--spip", NULL))
        {
            spec.spipHex = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--cookie", NULL))
        {
            spec.cookieHex = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--ke", NULL))
        {
            spec.keHex = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--proposal", NULL))
        {
            spec.proposalSpec = takeValue(argc, argv, &i);
        }
        else
        {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 1;
        }
    }
    if (spec.mode < 0 || spec.identityKind < 0)
    {
        fprintf(stderr, "invalid mode or idtype\n");
        return 1;
    }
    struct probeConfig config;
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    if (cliBuildPacket(&spec, &config, packet, sizeof packet, &length) != probeOk)
    {
        fprintf(stderr, "invalid build parameters\n");
        return 1;
    }
    char hex[ISAKMPMAXLEN * 2 + 1];
    cliHexEncode(packet, length, hex, sizeof hex);
    printf("%s\n", hex);
    return 0;
}

static int runParse(int argc, char **argv)
{
    const char *path = NULL;
    int json = 0;
    for (int i = 2; i < argc; i++)
    {
        if (flagMatches(argv[i], "--file", "-f"))
        {
            path = takeValue(argc, argv, &i);
        }
        else if (flagMatches(argv[i], "--json", NULL))
        {
            json = 1;
        }
        else
        {
            fprintf(stderr, "unknown option %s\n", argv[i]);
            return 1;
        }
    }
    if (path == NULL)
    {
        fprintf(stderr, "parse requires -f packet.hex\n");
        return 1;
    }
    uint8_t packet[ISAKMPMAXLEN];
    size_t length = 0;
    if (cliReadHexFile(path, packet, sizeof packet, &length) != 0)
    {
        fprintf(stderr, "cannot read valid hex packet from %s\n", path);
        return 2;
    }
    char buffer[8192];
    if (cliSummarize(packet, length, json, buffer, sizeof buffer) != 0)
    {
        fprintf(stderr, "packet is not a parseable isakmp message\n");
        return 2;
    }
    printf("%s\n", buffer);
    return 0;
}

static int runVids(void)
{
    char buffer[8192];
    if (outputVendorsText(buffer, sizeof buffer) != 0)
    {
        return 2;
    }
    printf("%s", buffer);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || flagMatches(argv[1], "--help", "-h"))
    {
        printUsage();
        return argc < 2 ? 1 : 0;
    }
    if (strcmp(argv[1], "probe") == 0)
    {
        return runProbe(argc, argv);
    }
    if (strcmp(argv[1], "listen") == 0)
    {
        return runListen(argc, argv);
    }
    if (strcmp(argv[1], "build") == 0)
    {
        return runBuild(argc, argv);
    }
    if (strcmp(argv[1], "parse") == 0)
    {
        return runParse(argc, argv);
    }
    if (strcmp(argv[1], "vids") == 0)
    {
        return runVids();
    }
    fprintf(stderr, "unknown command %s\n", argv[1]);
    printUsage();
    return 1;
}
