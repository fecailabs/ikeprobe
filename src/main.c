#include <stdio.h>
#include <string.h>
#include "commands.h"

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

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)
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
