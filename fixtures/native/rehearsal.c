#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static unsigned records;
static long tid;

static void marker(const char *kind, const char *format, ...) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        exit(2);
    }
    uint64_t ns = (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
    printf("%s\t%" PRIx64 "\t%d", kind, ns, (int)getpid());
    if (format) {
        va_list args;
        va_start(args, format);
        putchar('\t');
        vprintf(format, args);
        va_end(args);
    }
    putchar('\n');
    records++;
}

static void observe(void *received) {
    marker("PROBE", "%ld\t%" PRIxPTR, tid, (uintptr_t)received);
}

static void register_code(void *entry, const char *alias, const char *map_id) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        exit(3);
    }
    char *line = NULL;
    size_t capacity = 0;
    int found = 0;
    while (getline(&line, &capacity, maps) > 0) {
        uintptr_t first, end, offset;
        char permissions[5];
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR, &first, &end, permissions, &offset) != 4) {
            continue;
        }
        if (permissions[2] == 'x' && (uintptr_t)entry >= first && (uintptr_t)entry < end) {
            marker("MAP", "%s\t%" PRIxPTR "\t%" PRIxPTR "\t%" PRIxPTR "\t%s",
                   map_id, first, end, offset, alias);
            found = 1;
            break;
        }
    }
    free(line);
    fclose(maps);
    if (!found) {
        exit(4);
    }
}

typedef int (*provider)(void (*)(void *), const unsigned char *, size_t);

static void exercise(const char *path, const char *alias, const char *phase, const char *map_id, int lose_map) {
    static const unsigned char message[] = "cipher route fixture";
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        exit(5);
    }
    void *entry = dlsym(handle, "provider_digest");
    if (!entry) {
        exit(6);
    }
    register_code(entry, alias, map_id);
    marker("ENTER", "%ld\t%s\t%s", tid, phase, map_id);
    if (lose_map) {
        marker("LOSS", "maps\t1");
    }
    provider call = (provider)entry;
    if (call(observe, message, sizeof(message) - 1) < 0) {
        exit(7);
    }
    marker("LEAVE", "%ld\t%s", tid, map_id);
    if (dlclose(handle) != 0) {
        exit(8);
    }
    marker("UNMAP", "%s", map_id);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        return 1;
    }
    const char *mode = argv[1];
    tid = syscall(SYS_gettid);
    puts("CIPHER-MARKERS\t1");
    marker("OPEN", "worker");
    if (!strcmp(mode, "baseline")) {
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 0);
        exercise("./legacy.so", "legacy", "seal", "message", 0);
    } else if (!strcmp(mode, "candidate") || !strcmp(mode, "loss")) {
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 0);
        exercise("./candidate.so", "candidate", "seal", "message", !strcmp(mode, "loss"));
    } else if (!strcmp(mode, "loss-both")) {
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 1);
        exercise("./candidate.so", "candidate", "seal", "message", 1);
    } else if (!strcmp(mode, "mixed")) {
        exercise("./legacy.so", "legacy", "seal", "message", 0);
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 1);
    } else if (!strcmp(mode, "recheck")) {
        exercise("./candidate.so", "candidate", "seal", "message", 0);
    } else if (!strcmp(mode, "recheck-loss")) {
        exercise("./candidate.so", "candidate", "seal", "message", 1);
    } else if (!strcmp(mode, "recheck-negotiate")) {
        exercise("./legacy.so", "legacy", "negotiate", "handshake", 0);
    } else if (!strcmp(mode, "recheck-stray")) {
        exercise("./candidate.so", "candidate", "seal-retry", "message", 0);
    } else {
        return 1;
    }
    marker("EXIT", NULL);
    printf("COMPLETE\t%u\n", records);
    return fflush(stdout) == 0 ? 0 : 9;
}
