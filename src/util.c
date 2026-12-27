#include "ld.h"
#include <math.h>
#include <stdarg.h>

Options opt;
const Cipher *cur;
int show, quiet;

static void say(const char *pre, const char *f, va_list a) {
    fputs(pre, stderr);
    vfprintf(stderr, f, a);
    fputc('\n', stderr);
}

void die(const char *f, ...) {
    va_list a;
    va_start(a, f);
    say("error: ", f, a);
    exit(1);
}

void calc(const char *f, ...) {
    if (!show) return;
    va_list a;
    va_start(a, f);
    say("  ", f, a);
    va_end(a);
}

void note(const char *f, ...) {
    if (quiet) return;
    va_list a;
    va_start(a, f);
    say("", f, a);
    va_end(a);
}

void *mem(size_t n) {
    void *p = calloc(1, n + 1);
    if (!p) die("out of memory");
    return p;
}

Buf buf(size_t n) { return (Buf){mem(n), n}; }

Buf text(const char *s) {
    Buf b = buf(strlen(s));
    memcpy(b.p, s, b.n);
    return b;
}

char *hex(const void *p, size_t n) {
    char *s = mem(n * 2);
    for (size_t i = 0; i < n; i++) sprintf(s + i * 2, "%02x", ((const u8 *)p)[i]);
    return s;
}

char *big(mpz_srcptr n) {
    char *s = mpz_get_str(NULL, 10, n);
    size_t l = strlen(s);
    if (l <= 60) return s;
    char *r = mem(80);
    sprintf(r, "%.12s...%s(%zu bits)", s, s + l - 12, mpz_sizeinbase(n, 2));
    return r;
}

const char *need(const char *v, const char *flag) {
    if (!v || !*v) die("%s needs %s (%s)", cur->name, flag, cur->key);
    return v;
}

int is(const char *name) { return !strcmp(cur->name, name); }

int unhex(Buf in, Buf *out) {
    Buf o = buf(in.n / 2 + 1);
    size_t n = 0;
    for (size_t i = 0; i < in.n; i++) {
        if (isspace(in.p[i]) || in.p[i] == ':') continue;
        if (!isxdigit(in.p[i])) return 0;
        int v = isdigit(in.p[i]) ? in.p[i] - '0' : tolower(in.p[i]) - 'a' + 10;
        o.p[n / 2] = o.p[n / 2] << 4 | v;
        n++;
    }
    if (n % 2) return 0;
    o.n = n / 2;
    *out = o;
    return 1;
}

int unbase64(Buf in, Buf *out) {
    static const char *abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    Buf o = buf(in.n);
    size_t n = 0, pads = 0;
    u32 acc = 0;
    o.n = 0;
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i];
        if (isspace(c)) continue;
        if (c == '=') { pads++; continue; }
        if (c == '-') c = '+';
        if (c == '_') c = '/';
        const char *q = c ? strchr(abc, c) : NULL;
        if (!q || pads) return 0;
        acc = acc << 6 | (u32)(q - abc);
        if (n++ % 4) o.p[o.n++] = acc >> (6 - 2 * ((n - 1) % 4)) & 255;
    }
    if (n % 4 == 1 || pads > 2 || (pads && (n + pads) % 4)) return 0;
    *out = o;
    return 1;
}

int printable(Buf b) {
    for (size_t i = 0; i < b.n; i++)
        if (b.p[i] == 127 || (b.p[i] < 32 && !isspace(b.p[i]))) return 0;
    return 1;
}

Buf decode(Buf in, const char *f) {
    Buf o;
    if (f && !strcmp(f, "raw")) return in;
    if (f && !strcmp(f, "hex")) { if (unhex(in, &o)) return o; die("input is not valid hex"); }
    if (f && !strcmp(f, "base64")) { if (unbase64(in, &o)) return o; die("input is not valid base64"); }
    if (f) die("unknown format '%s' (hex, base64, raw)", f);
    if (!printable(in)) return in;
    if (unhex(in, &o) || unbase64(in, &o)) return o;
    die("input is neither hex nor base64, use --format raw");
}

Buf keybytes(const char *s, const char *flag, const int *sizes) {
    need(s, flag);
    Buf raw = text(s), o;
    if (!strncmp(s, "hex:", 4)) o = decode(text(s + 4), "hex");
    else if (!strncmp(s, "base64:", 7)) o = decode(text(s + 7), "base64");
    else if (!strncmp(s, "raw:", 4)) o = text(s + 4);
    else if (!sizes) return raw;
    else {
        for (const int *z = sizes; *z; z++) if (unhex(raw, &o) && o.n == (size_t)*z) return o;
        for (const int *z = sizes; *z; z++) if (unbase64(raw, &o) && o.n == (size_t)*z) return o;
        o = raw;
    }
    if (!o.n) die("%s is empty", flag);
    if (!sizes) return o;
    char list[128] = "";
    for (const int *z = sizes; *z; z++) {
        if (o.n == (size_t)*z) return o;
        sprintf(list + strlen(list), "%s%d", z == sizes ? "" : "/", *z);
    }
    die("%s must be %s bytes (hex, base64 or raw)", flag, list);
}

Buf unpad(Buf b, int block) {
    if (opt.nopad) return b;
    int k = b.n ? b.p[b.n - 1] : 0;
    if (!k || k > block || (size_t)k > b.n) die("bad padding: wrong key, IV or mode (or try --no-padding)");
    for (int i = 1; i <= k; i++)
        if (b.p[b.n - i] != k) die("bad padding: wrong key, IV or mode (or try --no-padding)");
    calc("padding: last byte = %d, remove %d bytes", k, k);
    b.n -= k;
    return b;
}

double english(Buf b) {
    static const double f[] = {8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2, 6.1, 7, .15, .77, 4, 2.4,
                               6.7, 7.5, 1.9, .095, 6, 6.3, 9.1, 2.8, .98, 2.4, .15, 2, .074};
    double s = 0;
    for (size_t i = 0; i < b.n; i++) {
        int c = b.p[i];
        if (isalpha(c)) s += log(f[tolower(c) - 'a'] / 100) + (islower(c) ? .1 : 0);
        else if (c == ' ') s += log(.13);
        else s += c > 126 || (c < 32 && c != '\n') ? -20 : -5;
    }
    return s;
}
