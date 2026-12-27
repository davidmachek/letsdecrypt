#include "ld.h"

static Buf bits(Buf in, const char *abc, int w) {
    Buf o = buf(in.n);
    u32 acc = 0;
    int have = 0;
    o.n = 0;
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i];
        if (isspace(c) || c == '=') continue;
        if (w < 6) c = toupper(c);
        if (w == 6 && c == '-') c = '+';
        if (w == 6 && c == '_') c = '/';
        const char *q = c ? strchr(abc, c) : NULL;
        if (!q) die("'%c' is not a %s character", in.p[i], cur->name);
        int v = q - abc;
        acc = (acc << w | v) & 0xffff;
        have += w;
        calc("%c = %d, buffer = buffer * %d + %d", c, v, 1 << w, v);
        if (have >= 8) {
            have -= 8;
            o.p[o.n++] = acc >> have;
            calc("take 8 bits: %d -> %s", o.p[o.n - 1], hex(o.p + o.n - 1, 1));
        }
    }
    if (have >= w) die("%s input has the wrong length", cur->name);
    return o;
}

static Buf base64(Buf in) { return bits(in, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", 6); }
static Buf base32(Buf in) { return bits(in, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 5); }
static Buf base16(Buf in) { return bits(in, "0123456789ABCDEF", 4); }
static Buf binary(Buf in) { return bits(in, "01", 1); }

static Buf base58(Buf in) {
    static const char *abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    mpz_t n;
    mpz_init(n);
    size_t zeros = 0, len = 0;
    int lead = 1;
    for (size_t i = 0; i < in.n; i++) {
        if (isspace(in.p[i])) continue;
        const char *q = in.p[i] ? strchr(abc, in.p[i]) : NULL;
        if (!q) die("'%c' is not a base58 character", in.p[i]);
        if (q != abc) lead = 0;
        zeros += lead;
        mpz_mul_ui(n, n, 58);
        mpz_add_ui(n, n, q - abc);
        calc("n = n * 58 + %d = %s", (int)(q - abc), big(n));
    }
    Buf o = buf(zeros + in.n);
    if (mpz_sgn(n)) mpz_export(o.p + zeros, &len, 1, 1, 1, 0, n);
    o.n = zeros + len;
    calc("n in base 256 = %s", hex(o.p, o.n));
    return o;
}

static Buf ascii85(Buf in) {
    Buf o = buf(in.n * 4 + 8);
    u64 v = 0;
    int k = 0;
    size_t i = 0;
    o.n = 0;
    if (in.n > 1 && in.p[0] == '<' && in.p[1] == '~') i = 2;
    for (; i < in.n && in.p[i] != '~'; i++) {
        int c = in.p[i];
        if (isspace(c)) continue;
        if (c == 'z' && !k) { o.n += 4; calc("z = 00000000"); continue; }
        if (c < '!' || c > 'u') die("'%c' is not an ascii85 character", c);
        v = v * 85 + c - '!';
        if (++k < 5) continue;
        if (v > 0xffffffff) die("ascii85 group is too large");
        wbe(o.p + o.n, v);
        calc("sum of digit * 85^i = %lu -> %s", (unsigned long)v, hex(o.p + o.n, 4));
        o.n += 4;
        v = k = 0;
    }
    if (k == 1) die("ascii85 input has the wrong length");
    if (k) {
        for (int j = k; j < 5; j++) v = v * 85 + 84;
        wbe(o.p + o.n, v);
        calc("last group = %lu -> %s", (unsigned long)v, hex(o.p + o.n, k - 1));
        o.n += k - 1;
    }
    return o;
}

static Buf url(Buf in) {
    Buf o = buf(in.n);
    o.n = 0;
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i];
        if (c == '%') {
            Buf b;
            if (i + 2 >= in.n || !unhex((Buf){in.p + i + 1, 2}, &b)) die("bad %% escape");
            c = b.p[0];
            calc("%%%.2s = %d", in.p + i + 1, c);
            i += 2;
        } else if (c == '+') c = ' ';
        o.p[o.n++] = c;
    }
    return o;
}

const Cipher encodings[] = {
    {"base64", "Encodings", "", base64},
    {"base58", "Encodings", "", base58},
    {"base32", "Encodings", "", base32},
    {"base16", "Encodings", "", base16},
    {"ascii85", "Encodings", "", ascii85},
    {"binary", "Encodings", "", binary},
    {"url", "Encodings", "", url},
    {0}};
