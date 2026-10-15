/*
 * File driver for the leptonica pageseg fuzzer.
 *
 * The libFuzzer main reads its input through libstdc++ streams, which are not
 * instrumented, so under SymCC that read would stay concrete.  This driver
 * moves the file read into the instrumented program itself (open/read), which
 * is what turns the input bytes symbolic when SYMCC_INPUT_FILE points at the
 * same file.
 *
 * Do NOT define _FILE_OFFSET_BITS here: it makes glibc's headers redirect
 * open() to open64(), and SymCC's opening-time replacement matches on the
 * plain symbol name, so the read would silently stay concrete.
 *
 * The dynamic-execution protocol may hand libFuzzer-style flags before or
 * after the input path; the first non-flag argument is taken as the input and
 * anything else is ignored.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv)
{
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] != '-') {
            path = argv[i];
            break;
        }
    }
    if (path == NULL) {
        fprintf(stderr, "usage: %s [flags] INPUT_FILE\n", argv[0]);
        return 2;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror(path);
        return 2;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > (256L << 20)) {
        fprintf(stderr, "input has an unsupported size\n");
        close(fd);
        return 2;
    }

    size_t size = (size_t)st.st_size;
    uint8_t *data = malloc(size ? size : 1);
    if (!data) {
        perror("malloc input");
        close(fd);
        return 2;
    }

    size_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, data + got, size - got);
        if (n <= 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    if (got != size) {
        fprintf(stderr, "short read from input\n");
        free(data);
        return 2;
    }

    LLVMFuzzerTestOneInput(data, size);
    free(data);
    return 0;
}
