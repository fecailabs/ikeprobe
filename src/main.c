#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc < 2)
    {
        printf("usage: %s <probe|listen|build|parse|vids> [options]\n", argv[0]);
        return 1;
    }
    printf("command %s is not implemented yet\n", argv[1]);
    return 1;
}
