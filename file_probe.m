// bully_redirect (saved as file_probe.m) - iOS arm64, ObjC + fishhook
// Redirects Bully's fopen() reads to <Documents>/<same relative path> when that file exists.
// Log: Documents/bully_redirect.txt   Buzz x1 = loaded, buzz x2 = first file redirected.
#import <Foundation/Foundation.h>
#import <AudioToolbox/AudioToolbox.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "fishhook.h"

static char g_docs[1024], g_bundle[1024];
static int g_log = -1;
static atomic_int g_n, g_buzzed;
static FILE *(*real_fopen)(const char *, const char *);

static void logline(const char *fmt, ...) {
    if (g_log < 0) return;
    char b[2600];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) write(g_log, b, (size_t)(n < (int)sizeof b ? n : (int)sizeof b - 1));
}

static int is_regular_file(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

static FILE *h_fopen(const char *path, const char *mode) {
    if (!path || !mode) return real_fopen(path, mode);
    int n = atomic_fetch_add(&g_n, 1);

    if (mode[0] == 'r' && !strchr(mode, '+')) {
        const char *rel = path;
        size_t bl = strlen(g_bundle);
        if (bl && strncmp(path, g_bundle, bl) == 0 && path[bl] == '/') rel = path + bl + 1;

        if (rel[0] != '/') {
            char norm[1024];
            size_t i = 0;
            for (; rel[i] && i < sizeof norm - 1; i++) norm[i] = (rel[i] == '\\') ? '/' : rel[i];
            norm[i] = 0;

            // try Documents/<rel>, then Documents/<rel without leading "BullyOrig/">
            const char *tries[2] = { norm, strncmp(norm, "BullyOrig/", 10) == 0 ? norm + 10 : NULL };
            for (int t = 0; t < 2; t++) {
                if (!tries[t]) continue;
                char cand[2100];
                snprintf(cand, sizeof cand, "%s/%s", g_docs, tries[t]);
                if (!is_regular_file(cand)) continue;
                FILE *f = real_fopen(cand, mode);
                if (!f) continue;
                if (n < 1500) logline("[%d] REDIRECT \"%s\" -> \"%s\"\n", n, path, cand);
                if (atomic_exchange(&g_buzzed, 1) == 0) AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
                return f;
            }
        }
    }
    if (n < 1500) logline("[%d] pass     \"%s\" (%s)\n", n, path, mode);
    return real_fopen(path, mode);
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
    mkdir(p, 0755);                       // so the folder shows up in Files
    logline("bully_redirect pid=%d\ndocs=%s\nbundle=%s\n", (int)getpid(), g_docs, g_bundle);

    struct rebinding rb = { "fopen", (void *)h_fopen, (void **)&real_fopen };
    rebind_symbols(&rb, 1);               // global: patches every loaded image incl. bully
    AudioServicesPlaySystemSound(kSystemSoundID_Vibrate);
    logline("hook installed\n");
}
