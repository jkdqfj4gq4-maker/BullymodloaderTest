// bully_redirect v3.1 (saved as file_probe.m) - iOS arm64, ObjC + fishhook
// fopen() reads of bundle files are redirected to <Documents>/<same relative path> when that file exists.
// v3.1: relative paths such as "Bully/foo.tex" are now treated as bundle-relative too, so
//       replacement textures/models go in Documents/Bully/<same name>.
// Log: Documents/bully_redirect.txt (rewritten each launch)
//   WANT     = drop path for a file (+ whether the stock loose file exists in the bundle)
//   REDIRECT = your file was served   TRACE = full call order around any "scripts" open
// Buzz x1 = loaded, buzz x2 = first file redirected.
#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "fishhook.h"

#define SEEN_SLOTS 16384
#define LOG_MAX_LINES 12000
#define TRACE_WINDOW 14

static char g_docs[1024], g_bundle[1024];
static int g_log = -1;
static atomic_int g_lines, g_buzzed, g_trace;
static _Atomic uint64_t g_seen[SEEN_SLOTS];
static FILE *(*real_fopen)(const char *, const char *);

static void logline(const char *fmt, ...) {
    if (g_log < 0 || atomic_fetch_add(&g_lines, 1) > LOG_MAX_LINES) return;
    int e = errno;                                   // never disturb the game's errno
    char b[2600];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
    errno = e;
}

// 1 the first time a string is seen (lock-free hash set), 0 afterwards
static int first_time(const char *s) {
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++) { h ^= (unsigned char)*s; h *= 1099511628211ULL; }
    h |= 1;
    uint32_t k = (uint32_t)(h % SEEN_SLOTS);
    for (uint32_t i = 0; i < SEEN_SLOTS; i++, k = (k + 1) % SEEN_SLOTS) {
        uint64_t cur = atomic_load(&g_seen[k]);
        if (cur == h) return 0;
        if (cur == 0) {
            uint64_t exp = 0;
            if (atomic_compare_exchange_strong(&g_seen[k], &exp, h)) return 1;
            if (exp == h) return 0;
        }
    }
    return 0;
}

static int is_regular_file(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static FILE *h_fopen(const char *path, const char *mode) {
    if (!path || !mode) return real_fopen(path, mode);

    // trace window: a "scripts" open arms it, the next TRACE_WINDOW opens are logged in full
    int hot = strcasestr(path, "scripts") != NULL;
    if (hot) atomic_store(&g_trace, TRACE_WINDOW);
    int tr = hot;
    if (!tr && atomic_load(&g_trace) > 0) { atomic_fetch_sub(&g_trace, 1); tr = 1; }

    const char *rel = NULL;
    size_t bl = strlen(g_bundle);
    if (bl && strncmp(path, g_bundle, bl) == 0 && path[bl] == '/') rel = path + bl + 1;
    else if (path[0] != '/') rel = path;             // relative paths like "Bully/foo.tex"

    if (!rel) {                                      // absolute path outside the bundle: saves, settings...
        if (first_time(path)) logline("other   %s (%s)\n", path, mode);
        return real_fopen(path, mode);
    }

    char norm[1024];
    size_t i = 0;
    for (; rel[i] && i < sizeof norm - 1; i++) norm[i] = (rel[i] == '\\') ? '/' : rel[i];
    norm[i] = 0;

    if (mode[0] == 'r' && !strchr(mode, '+')) {
        // try Documents/<rel>, then Documents/<rel without leading "bullyorig/">
        const char *tries[2] = { norm, strncasecmp(norm, "bullyorig/", 10) == 0 ? norm + 10 : NULL };
        for (int t = 0; t < 2; t++) {
            if (!tries[t]) continue;
            char cand[2100];
            snprintf(cand, sizeof cand, "%s/%s", g_docs, tries[t]);
            if (!is_regular_file(cand)) continue;
            FILE *f = real_fopen(cand, mode);
            if (!f) continue;
            if (first_time(cand)) logline("REDIRECT %s -> %s\n", norm, cand);
            if (tr) logline("TRACE   %s => REDIRECTED\n", norm);
            if (atomic_exchange(&g_buzzed, 1) == 0) AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
            return f;
        }
    }

    FILE *f = real_fopen(path, mode);
    int e = errno;
    if (first_time(norm))
        logline("WANT    Documents/%s  (%s) %s\n", norm, mode, f ? "[stock file present]" : "[NOT in bundle]");
    if (tr) logline("TRACE   %s => %s\n", norm, f ? "stock opened" : "NULL");
    errno = e;
    return f;
}

__attribute__((constructor))
static void init(void) {
    @autoreleasepool {
        NSString *d = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        const char *dp = d.fileSystemRepresentation;
        const char *bp = NSBundle.mainBundle.bundlePath.fileSystemRepresentation;
        strlcpy(g_docs, dp ? dp : "", sizeof g_docs);
        strlcpy(g_bundle, bp ? bp : "", sizeof g_bundle);
    }
    if (!g_docs[0]) return;

    char p[1100];
    snprintf(p, sizeof p, "%s/bully_redirect.txt", g_docs);
    g_log = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    snprintf(p, sizeof p, "%s/BullyOrig", g_docs);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/Bully", g_docs);       // drop folder for textures/models: Documents/Bully/<name>
    mkdir(p, 0755);
    logline("bully_redirect v3.1 pid=%d\ndocs=%s\nbundle=%s\n", (int)getpid(), g_docs, g_bundle);

    struct rebinding rb = { "fopen", (void *)h_fopen, (void **)&real_fopen };
    rebind_symbols(&rb, 1);
    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("hook installed\n");
}
