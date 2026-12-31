#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCK_PATH "/run/wgrun.sock"

int main(int argc, char **argv)
{
    int i = 1;
    if (i < argc && strcmp(argv[i], "--") == 0)
        i++;
    const char *path = SOCK_PATH;
    if (i + 1 < argc && !strcmp(argv[i], "--socket")) {
        path = argv[i + 1];
        i += 2;
    }
    if (i >= argc || !*path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "usage: wgrun [--socket PATH] COMMAND [ARG...]\n");
        return 2;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("wgrun: socket");
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "wgrun: cannot connect to %s: %s (is wgrun service running?)\n",
                path, strerror(errno));
        return 1;
    }

    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "wgrun: no reply from daemon\n");
        return 1;
    }
    buf[n] = 0;
    if (strncmp(buf, "OK", 2) != 0) {
        fprintf(stderr, "wgrun: daemon error: %s", buf);
        return 1;
    }

    execvp(argv[i], &argv[i]);
    fprintf(stderr, "wgrun: exec %s: %s\n", argv[i], strerror(errno));
    return errno == ENOENT ? 127 : 126;
}
