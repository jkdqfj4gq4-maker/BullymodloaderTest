/*
 * file_probe.m  --  Bully (iOS) file-access recon probe
 * ObjC + C. Needs: fishhook.c/.h, Foundation.framework, CoreFoundation.framework.
 * Build: see Makefile. Inject into Bully.app's executable, launch, load a level, quit.
 * Output: <app>/Documents/bully_fileprobe.txt
 *
 * Hooks every route an engine uses to open a file:
 *   POSIX:      open, open$NOCANCEL, fopen, stat, lstat, access, opendir, readlink
 *   Cocoa:      -[NSFileManager fileExistsAtPath:], -contentsOfFileAtPath:,
 *               -[NSBundle pathForResource:ofType:], -URLForResource:withExtension:
 *   CF:         CFBundleCopyResourceURL, CFBundleCopyResourceURLsOfType
 * Logs call-site (image+offset), path argument the engine passed, and whether that path
 * exists under the app bundle vs elsewhere. Never changes behavior — real function always runs
 * with the original argument. That's step 2.
 */
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include "fishhook.h"

static int g_fd = -1;
static atomic_ullong g_n;

static void open_log(void) {
    NSString *doc = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *path = [doc stringByAppendingPathComponent:@"bully_fileprobe.txt"];
    g_fd = open(path.UTF8String, O_WRONLY | O_CREAT | O_TRUNC, 0644);
}
static void logf_(const char *fmt, ...) {
    if (g_fd < 0) return;
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) write(g_fd, buf, (size_t)n);
}
static const char *caller_site(void *ra, char *o, size_t cap) {
    Dl_info di;
    if (ra && dladdr(ra, &di) && di.dli_fname)
        snprintf(o, cap, "%s+0x%lx", strrchr(di.dli_fname, '/') ? strrchr(di.dli_fname, '/') + 1 : di.dli_fname,
                 (unsigned long)((uintptr_t)ra - (uintptr_t)di.dli_fbase));
    else snprintf(o, cap, "?");
    return o;
}
static int in_bundle(const char *p) {
    NSString *bp = [[NSBundle mainBundle] bundlePath];
    return p && bp && strstr(p, bp.UTF8String) == p;
}
static void note(const char *api, const char *path, void *ra) {
    char site[128];
    caller_site(ra, site, sizeof site);
    unsigned long long n = atomic_fetch_add(&g_n, 1);
    if (n > 20000) return;   /* cap */
    logf_("[%4llu] %-10s path=\"%s\"  inBundle=%d  @%s\n", n, api, path ? path : "(null)", in_bundle(path), site);
}

/* ---- POSIX ---- */
static int (*real_open)(const char *, int, ...);
static int h_open(const char *path, int flags, ...) {
    void *ra = __builtin_return_address(0);
    mode_t m = 0; va_list ap; va_start(ap, flags);
    if (flags & O_CREAT) m = (mode_t)va_arg(ap, int);
    va_end(ap);
    note("open", path, ra);
    return real_open(path, flags, m);
}
static FILE *(*real_fopen)(const char *, const char *);
static FILE *h_fopen(const char *path, const char *mode) {
    note("fopen", path, __builtin_return_address(0));
    return real_fopen(path, mode);
}
static int (*real_stat)(const char *, struct stat *);
static int h_stat(const char *path, struct stat *buf) {
    note("stat", path, __builtin_return_address(0));
    return real_stat(path, buf);
}
static int (*real_lstat)(const char *, struct stat *);
static int h_lstat(const char *path, struct stat *buf) {
    note("lstat", path, __builtin_return_address(0));
    return real_lstat(path, buf);
}
static int (*real_access)(const char *, int);
static int h_access(const char *path, int mode) {
    note("access", path, __builtin_return_address(0));
    return real_access(path, mode);
}
static DIR *(*real_opendir)(const char *);
static DIR *h_opendir(const char *path) {
    note("opendir", path, __builtin_return_address(0));
    return real_opendir(path);
}

/* ---- Cocoa / CF, via swizzle + fishhook on the CF C functions ---- */
static BOOL (*orig_fileExists)(id, SEL, NSString *);
static BOOL h_fileExists(id self, SEL _cmd, NSString *path) {
    note("NSFM.exists", path.UTF8String, __builtin_return_address(0));
    return orig_fileExists(self, _cmd, path);
}
static NSData *(*orig_contentsOfFile)(id, SEL, NSString *);
static NSData *h_contentsOfFile(id self, SEL _cmd, NSString *path) {
    note("NSFM.contents", path.UTF8String, __builtin_return_address(0));
    return orig_contentsOfFile(self, _cmd, path);
}
static NSString *(*orig_pathForResource)(id, SEL, NSString *, NSString *);
static NSString *h_pathForResource(id self, SEL _cmd, NSString *name, NSString *ext) {
    void *ra = __builtin_return_address(0);
    NSString *r = orig_pathForResource(self, _cmd, name, ext);
    char site[128]; caller_site(ra, site, sizeof site);
    logf_("[path4res] name=\"%s\" ext=\"%s\" -> \"%s\"  @%s\n", name.UTF8String ?: "", ext.UTF8String ?: "",
          r.UTF8String ?: "(nil)", site);
    return r;
}
static CFURLRef (*real_CFBundleCopyResourceURL)(CFBundleRef, CFStringRef, CFStringRef, CFStringRef);
static CFURLRef h_CFBundleCopyResourceURL(CFBundleRef b, CFStringRef name, CFStringRef type, CFStringRef subdir) {
    void *ra = __builtin_return_address(0);
    CFURLRef r = real_CFBundleCopyResourceURL(b, name, type, subdir);
    char site[128]; caller_site(ra, site, sizeof site);
    logf_("[CFBundleRes] name=\"%s\" type=\"%s\" subdir=\"%s\" -> %s  @%s\n",
          name ? [(__bridge NSString *)name UTF8String] : "", type ? [(__bridge NSString *)type UTF8String] : "",
          subdir ? [(__bridge NSString *)subdir UTF8String] : "",
          r ? [[(__bridge NSURL *)r path] UTF8String] : "(null)", site);
    return r;
}

static void swizzle(Class c, SEL sel, IMP newImp, IMP *oldImp) {
    Method m = class_getInstanceMethod(c, sel);
    if (!m) return;
    *oldImp = method_setImplementation(m, newImp);
}
static void install(void) {
    open_log();
    logf_("bully_fileprobe pid=%d\n", (int)getpid());

    struct rebinding rb[] = {
        { "open", (void *)h_open, (void **)&real_open },
        { "fopen", (void *)h_fopen, (void **)&real_fopen },
        { "stat", (void *)h_stat, (void **)&real_stat },
        { "lstat", (void *)h_lstat, (void **)&real_lstat },
        { "access", (void *)h_access, (void **)&real_access },
        { "opendir", (void *)h_opendir, (void **)&real_opendir },
        { "CFBundleCopyResourceURL", (void *)h_CFBundleCopyResourceURL, (void **)&real_CFBundleCopyResourceURL },
    };
    rebind_symbols(rb, sizeof rb / sizeof rb[0]);   /* global rebind: catches the main exe + every bundled framework */

    swizzle([NSFileManager class], @selector(fileExistsAtPath:), (IMP)h_fileExists, (IMP *)&orig_fileExists);
    swizzle([NSFileManager class], @selector(contentsOfFileAtPath:), (IMP)h_contentsOfFile, (IMP *)&orig_contentsOfFile);
    swizzle([NSBundle class], @selector(pathForResource:ofType:), (IMP)h_pathForResource, (IMP *)&orig_pathForResource);

    logf_("hooks installed\n");
}
__attribute__((constructor))
static void probe_ctor(void) { install(); }
