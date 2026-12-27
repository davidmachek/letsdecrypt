#include "ld.h"
#include <math.h>
#include <stdarg.h>

static const double EN[26] = {8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2, 6.1, 7, .15, .77, 4, 2.4,
                              6.7, 7.5, 1.9, .095, 6, 6.3, 9.1, 2.8, .98, 2.4, .15, 2, .074};
static int top;

static void hit(int p, const char *f, ...) {
    va_list a;
    va_start(a, f);
    printf("[%3d%%] ", p);
    vprintf(f, a);
    putchar('\n');
    va_end(a);
    if (p > top) top = p;
}

static int pct(double x) { return x < 0 ? 0 : x > 1 ? 100 : (int)(x * 100 + .5); }

static double ioc(const int *c, int n) {
    double s = 0;
    if (n < 2) return 0;
    for (int i = 0; i < 26; i++) s += c[i] * (c[i] - 1.0);
    return s / (n * (n - 1.0));
}

static double chi(const int *c, int n, int s) {
    double x = 0;
    for (int i = 0; i < 26; i++) {
        double e = EN[i] / 100 * n, o = c[(i + s) % 26];
        x += (o - e) * (o - e) / e;
    }
    return x / n;
}

static int shift(const int *c, int n) {
    int b = 0;
    for (int s = 1; s < 26; s++) if (chi(c, n, s) < chi(c, n, b)) b = s;
    return b;
}

static double fluent(Buf b) { return b.n ? english(b) / b.n : -99; }

static int good(Buf b) {
    size_t a = 0, s = 0;
    for (size_t i = 0; i < b.n; i++) a += !!isalpha(b.p[i]), s += b.p[i] == ' ';
    return printable(b) && (a + s) * 10 >= b.n * 9 && s * 100 >= b.n * 7 && s * 10 <= b.n * 3;
}

static void letters(Buf in) {
    int c[26] = {0}, n = 0;
    u8 *t = mem(in.n);
    for (size_t i = 0; i < in.n; i++)
        if (isalpha(in.p[i])) t[n] = toupper(in.p[i]) - 'A', c[t[n++]]++;
    if (n < 2) return;
    double conf = n >= 100 ? 1 : n / 100.0, ic = ioc(c, n);
    double fl[26];
    int b1 = 0, b2 = 1;
    Buf sh = buf(in.n);
    for (int k = 0; k < 26; k++) {
        for (size_t i = 0; i < in.n; i++) sh.p[i] = isalpha(in.p[i]) ? 'a' + (tolower(in.p[i]) - 'a' + 26 - k) % 26 : in.p[i];
        fl[k] = fluent(sh);
    }
    for (int k = 1; k < 26; k++) {
        if (fl[k] > fl[b1]) b2 = b1, b1 = k;
        else if (b2 == b1 || fl[k] > fl[b2]) b2 = k;
    }
    double gap = fl[b1] - fl[b2], lc = n >= 30 ? 1 : n / 30.0;
    printf("letters: %d, index of coincidence %.4f (English 0.0667, random 0.0385)\n", n, ic);
    if (n < 40) printf("note: short text, the estimate is uncertain\n");
    for (int k = 0; k < 26; k++) calc("shift %2d: chi-square %.3f, English score %.2f per character", k, chi(c, n, k), fl[k]);
    if (fl[b1] > -3.35 && gap > .25 && !b1 && ic > .055)
        hit(pct(lc * gap / .5), "Transposition: letter frequencies are plain English, only the order changed. Breakable by anagramming (rail fence, columnar, scytale)");
    else if (fl[b1] > -3.35 && gap > .25 && b1)
        hit(pct(lc * gap / .5), "Caesar shift %d: frequencies match English after shifting. Only 26 keys, try --caesar --key %d", b1, b1);
    else if (ic > .055)
        hit(pct(conf * (ic - .045) / .017), "Monoalphabetic substitution: IoC %.4f is close to English. Breakable by frequency analysis (E T A O I N S H R)", ic);
    else {
        int bp = 0;
        double ba = 0;
        for (int p = 2; p <= 30 && p * 8 <= n; p++) {
            double a = 0;
            for (int j = 0; j < p; j++) {
                int cc[26] = {0}, m = 0;
                for (int i = j; i < n; i += p) cc[t[i]]++, m++;
                a += ioc(cc, m) / p;
            }
            calc("period %2d: average IoC %.4f", p, a);
            if (a > ba + .004 || (!bp && a > .058)) { if (!bp || a > ba + .004) ba = a, bp = p; }
            if (a > .058 && bp == p) break;
        }
        if (bp && ba > .056) {
            char key[31] = {0};
            for (int j = 0; j < bp; j++) {
                int cc[26] = {0}, m = 0;
                for (int i = j; i < n; i += bp) cc[t[i]]++, m++;
                key[j] = 'A' + shift(cc, m);
            }
            int dc[26] = {0};
            for (int i = 0; i < n; i++) dc[(t[i] - key[i % bp] + 'A' + 26) % 26]++;
            double dx = chi(dc, n, 0), c2 = n / bp >= 25 ? 1 : n / bp / 25.0;
            double di = ioc(dc, n);
            calc("decrypt with %s: chi-square %.3f (English below %.3f), IoC %.4f", key, dx, .45 + 26.0 / n, di);
            if (dx > .45 + 26.0 / n || di < .058 || ba < .06) c2 = 0;
            if (c2 > 0) hit(pct(c2 * (ba - .045) / .017), "Polyalphabetic cipher with period %d (Friedman test). Likely Vigenere key: %s, try --vigenere --key %s", bp, key, key);
        }
        if (!top)
            hit(pct(conf * .15), "Flat letter frequencies (IoC %.4f) and no short period: long or running key, or a machine cipher such as Enigma", ic);
    }
}

static int bits(u8 x) { return __builtin_popcount(x); }

static Buf unxor(Buf b, Buf k) {
    Buf o = buf(b.n);
    for (size_t i = 0; i < b.n; i++) o.p[i] = b.p[i] ^ k.p[i % k.n];
    return o;
}

static Buf keyfor(Buf b, size_t w) {
    Buf k = buf(w);
    for (size_t j = 0; j < w; j++) {
        double best = -1e300;
        Buf col = buf(b.n / w + 1);
        col.n = 0;
        for (size_t i = j; i < b.n; i += w) col.p[col.n++] = b.p[i];
        for (int c = 0; c < 256; c++) {
            Buf t = unxor(col, (Buf){(u8 *)&c, 1});
            double s = english(t);
            if (s > best) best = s, k.p[j] = c;
            free(t.p);
        }
        free(col.p);
    }
    return k;
}

static void bytes(Buf b) {
    size_t n = b.n, cnt[256] = {0};
    double h = 0;
    for (size_t i = 0; i < n; i++) cnt[b.p[i]]++;
    for (int i = 0; i < 256; i++) if (cnt[i]) h -= (double)cnt[i] / n * log2((double)cnt[i] / n);
    double mx = log2(n < 256 ? n : 256), r = mx > 0 ? h / mx : 0;
    printf("bytes: %zu, entropy %.2f bits per byte (random: up to %.2f)\n", n, h, mx);
    printf("length: %s\n", n % 16 == 0 ? "multiple of 16, AES-like block cipher or stream" : n % 8 == 0 ? "multiple of 8, 64-bit block cipher (DES, Blowfish) or stream" : "not a block multiple, stream cipher or XOR");
    for (int bs = 16; bs >= 8; bs -= 8) {
        if (n % bs || n < (size_t)bs * 2) continue;
        int dup = 0;
        for (size_t i = bs; i < n; i += bs)
            for (size_t j = 0; j < i; j += bs)
                if (!memcmp(b.p + i, b.p + j, bs)) { dup++; break; }
        if (dup) { hit(dup > 3 ? 100 : 70 + dup * 10, "%d repeated %d-byte blocks: ECB mode, the structure of the plaintext leaks", dup, bs); break; }
    }
    Buf k1 = keyfor(b, 1), t = unxor(b, k1);
    double f = fluent(t);
    calc("best single-byte key %02x: %.2f per character", k1.p[0], f);
    if (good(t)) hit(98, "Single-byte XOR, key hex:%02x: \"%.40s\"", k1.p[0], t.p);
    else if (n >= 16) {
        size_t bw = 0;
        double bd = 1e9;
        for (size_t w = 2; w <= 40 && w * 4 <= n; w++) {
            double d = 0;
            size_t m = 0;
            for (size_t i = 0; i + 2 * w <= n && m < 40; i += w, m++)
                for (size_t j = 0; j < w; j++) d += bits(b.p[i + j] ^ b.p[i + w + j]);
            d /= m * w;
            calc("key length %2zu: normalized Hamming distance %.3f", w, d);
            if (d < bd - .01) bd = d, bw = w;
        }
        size_t gw = 0;
        double fs[41], gf = -1e9;
        for (int w = 0; w < 41; w++) fs[w] = -1e9;
        for (size_t w = 2; bw && w <= 40 && w * 8 <= n; w++) {
            double dd = 0;
            size_t m = 0;
            for (size_t i = 0; i + 2 * w <= n && m < 40; i += w, m++)
                for (size_t j = 0; j < w; j++) dd += bits(b.p[i + j] ^ b.p[i + w + j]);
            if (dd / (m * w) > bd + .3) continue;
            Buf k = keyfor(b, w);
            t = unxor(b, k);
            if (good(t) && fluent(t) > -3.25) fs[w] = fluent(t), gf = fs[w] > gf ? fs[w] : gf;
        }
        for (size_t w = 2; w <= 40 && !gw; w++) if (gf > -1e8 && fs[w] >= gf - .15) gw = w;
        for (size_t p = 1; gw && p < gw; p++) {
            if (gw % p) continue;
            Buf k = keyfor(b, gw);
            size_t bad = 0;
            for (size_t i = p; i < gw; i++) bad += k.p[i] != k.p[i % p];
            if (bad * 4 <= gw - p) { gw = p; break; }
        }
        if (gw) {
            Buf k = keyfor(b, gw);
            t = unxor(b, k);
            hit(92, "Repeating-key XOR, key length %zu, key hex:%s: \"%.40s\"", gw, hex(k.p, k.n), t.p);
        }
    }
    if (n >= 64 && r < .8 && top < 90) hit(pct((.92 - r) / .3), "Low entropy: the output is not random, a weak or homemade cipher leaks plaintext statistics");
    if (!top) hit(0, "No weakness found: the data looks random. A modern cipher cannot be broken from ciphertext alone, only through a weak key, IV reuse or a padding oracle");
}

static int fermat(mpz_t p, mpz_t q, mpz_t n) {
    mpz_t x, y;
    mpz_inits(x, y, NULL);
    mpz_sqrt(x, n);
    if (mpz_perfect_square_p(n)) { mpz_set(p, x); mpz_set(q, x); return 1; }
    mpz_add_ui(x, x, 1);
    for (int i = 0; i < 200000; i++, mpz_add_ui(x, x, 1)) {
        mpz_mul(y, x, x);
        mpz_sub(y, y, n);
        if (!mpz_perfect_square_p(y)) continue;
        mpz_sqrt(y, y);
        mpz_sub(p, x, y);
        mpz_add(q, x, y);
        return mpz_cmp_ui(p, 1) > 0;
    }
    return 0;
}

static int wiener(mpz_t d, mpz_t e, mpz_t n) {
    mpz_t a, b, q, h, h1, h2, k, k1, k2, t, phi, s;
    mpz_inits(a, b, q, h, h1, h2, k, k1, k2, t, phi, s, NULL);
    mpz_set(a, e);
    mpz_set(b, n);
    mpz_set_ui(h1, 1);
    mpz_set_ui(k2, 1);
    for (int i = 0; i < 5000 && mpz_sgn(b); i++) {
        mpz_fdiv_qr(q, t, a, b);
        mpz_set(a, b);
        mpz_set(b, t);
        mpz_mul(h, q, h1); mpz_add(h, h, h2); mpz_set(h2, h1); mpz_set(h1, h);
        mpz_mul(k, q, k1); mpz_add(k, k, k2); mpz_set(k2, k1); mpz_set(k1, k);
        if (!mpz_sgn(h)) continue;
        mpz_mul(t, e, k);
        mpz_sub_ui(t, t, 1);
        if (!mpz_divisible_p(t, h)) continue;
        mpz_divexact(phi, t, h);
        mpz_sub(s, n, phi);
        mpz_add_ui(s, s, 1);
        mpz_mul(t, s, s);
        mpz_submul_ui(t, n, 4);
        if (mpz_sgn(t) > 0 && mpz_perfect_square_p(t)) { mpz_set(d, k); return 1; }
    }
    return 0;
}

static void numbers(Buf in) {
    char *s = strdup((char *)in.p);
    mpz_t c[4096], n, e, p, q, d, r;
    size_t k = 0;
    int small = 1, poly = 1;
    for (char *t = strtok(s, " ,;\n\t"); t && k < 4096; t = strtok(NULL, " ,;\n\t")) {
        mpz_init(c[k]);
        if (mpz_set_str(c[k], t, 10)) return;
        if (mpz_cmp_ui(c[k], 26) > 0 || mpz_sgn(c[k]) <= 0) small = 0;
        long v = mpz_get_si(c[k]);
        if (strlen(t) != 2 || v / 10 < 1 || v / 10 > 5 || v % 10 < 1 || v % 10 > 5) poly = 0;
        k++;
    }
    if (!k) return;
    mpz_inits(n, e, p, q, d, r, NULL);
    if (!opt.key || !keynum(n, "n")) {
        if (opt.key && keynum(p, "p") && keynum(q, "q")) { hit(100, "The private primes p and q are known, the key is fully broken"); return; }
        if (poly) hit(100, "Polybius square coordinates: an encoding with a 5x5 table, try --polybius");
        else if (small) hit(100, "Numbers 1-26: A1Z26 encoding, not encryption, try --a1z26");
        else printf("numbers: %zu, give --key n=...,e=... to analyze RSA\n", k);
        return;
    }
    if (!keynum(e, "e")) mpz_set_ui(e, 65537);
    if (mpz_cmp_ui(n, 3) <= 0 || mpz_sgn(e) <= 0) die("n must be greater than 3 and e must be positive");
    size_t nb = mpz_sizeinbase(n, 2);
    printf("RSA modulus: %zu bits, e = %s\n", nb, big(e));
    if (!mpz_cmp_ui(e, 1)) hit(100, "e = 1: the ciphertext is the message");
    if (nb <= 1024) hit(nb <= 256 ? 100 : nb <= 512 ? 90 : 60, "n has only %zu bits: %s", nb, nb <= 512 ? "factorable on a home computer" : "below the 2048-bit minimum, factorable with large resources");
    if ((nb <= 160 && factor(p, q, n)) || fermat(p, q, n))
        hit(100, "n factored: p = %s, q = %s, try --rsa --key p=%s,q=%s,e=%s", big(p), big(q), mpz_get_str(NULL, 10, p), mpz_get_str(NULL, 10, q), mpz_get_str(NULL, 10, e));
    if (wiener(d, e, n)) hit(100, "Wiener attack: the private exponent d = %s is too small, try --rsa --key n=...,d=%s", big(d), mpz_get_str(NULL, 10, d));
    for (size_t i = 0; i < k; i++) {
        if (mpz_cmp_ui(e, 64) <= 0 && mpz_sgn(c[i]) > 0 && mpz_root(r, c[i], mpz_get_ui(e)))
            hit(100, "c%zu^(1/e) is an exact integer: no padding and a small message, m = %s", i + 1, big(r));
        for (size_t j = 0; j < i; j++)
            if (!mpz_cmp(c[i], c[j])) { hit(70, "c%zu = c%zu: textbook RSA without padding is deterministic, equal messages are visible", i + 1, j + 1); break; }
    }
    if (mpz_cmp_ui(e, 17) <= 0 && top < 100) hit(25, "Small e = %s: broken if the same message goes to %s receivers (Hastad) or padding is weak", big(e), big(e));
    if (!top) hit(0, "No weakness found in the public key");
}

static const struct { const char *n; int p; const char *w; } known[] = {
    {"caesar", 100, "only 25 possible keys"}, {"rot13", 100, "no key at all"}, {"rot47", 100, "no key at all"},
    {"atbash", 100, "no key at all"}, {"affine", 100, "only 311 possible keys"}, {"trithemius", 100, "no key at all"},
    {"substitution", 90, "frequency analysis"}, {"keyword", 90, "frequency analysis"},
    {"vigenere", 85, "Kasiski and Friedman tests find the key length"}, {"beaufort", 85, "Kasiski and Friedman tests"},
    {"variant-beaufort", 85, "Kasiski and Friedman tests"}, {"porta", 85, "Kasiski test, only 13 alphabets"},
    {"gronsfeld", 95, "only 10 values per key digit"}, {"autokey", 70, "the plaintext is the key, crib dragging"},
    {"playfair", 75, "digraph frequencies, a letter never pairs with itself"}, {"four-square", 70, "digraph frequency analysis"},
    {"hill", 80, "linear, broken by a few known letters"}, {"polybius", 100, "fixed table"}, {"bifid", 60, "period analysis"},
    {"nihilist", 70, "numbers reveal the key, Kasiski test"}, {"adfgx", 60, "broken by Painvin in 1918"},
    {"adfgvx", 60, "broken by Painvin in 1918"}, {"columnar", 70, "anagramming, letter frequencies unchanged"},
    {"double-columnar", 50, "multiple anagramming"}, {"rail-fence", 100, "very few keys"}, {"scytale", 100, "very few keys"},
    {"enigma", 60, "no letter encrypts to itself, cribs (Turing bombe)"}, {"chaocipher", 40, "known plaintext"},
    {"bacon", 100, "encoding"}, {"morse", 100, "encoding"}, {"tap", 100, "encoding"}, {"a1z26", 100, "encoding"},
    {"des", 90, "56-bit key, brute force in hours"}, {"3des", 30, "64-bit block, Sweet32 birthday attack"},
    {"blowfish", 30, "64-bit block, Sweet32 birthday attack"}, {"idea", 20, "64-bit block, weak keys"},
    {"tea", 60, "equivalent keys, related-key attacks"}, {"xtea", 20, "64-bit block, related-key attacks"},
    {"rc5", 15, "64-bit block"}, {"magma", 25, "64-bit block, reflection attacks"}, {"rc4", 70, "keystream biases, banned in TLS"},
    {"xor", 95, "repeating key, Hamming distance finds the key length"}, {"merkle-hellman", 100, "broken by Shamir in 1982"},
    {"otp", 0, "secure only if the key is random and never reused"}, {0}};

static int only(Buf b, const char *set) { return b.n && strspn((char *)b.p, set) == b.n; }

void vuln(Buf in) {
    Buf d;
    size_t a = 0, dig = 0, sp = 0;
    for (size_t i = 0; i < in.n; i++) a += !!isalpha(in.p[i]), dig += !!isdigit(in.p[i]), sp += !!isspace(in.p[i]);
    if (cur) {
        int f = 0;
        for (int i = 0; known[i].n; i++)
            if (is(known[i].n)) hit(known[i].p, "Algorithm --%s: %s", cur->name, known[i].w), f = 1;
        if (!f && !strcmp(cur->group, "Encodings")) hit(100, "Algorithm --%s: an encoding, not encryption", cur->name), f = 1;
        if (!f) printf("algorithm --%s: no practical attack known\n", cur->name);
        if (!strcmp(cur->group, "Block ciphers") && opt.mode && !strcmp(opt.mode, "ecb")) hit(50, "ECB mode: equal plaintext blocks give equal ciphertext blocks");
    }
    if (!printable(in)) bytes(in);
    else if (only(in, "0123456789 ,;\n\t")) numbers(in);
    else if (only(in, ".-/ \n")) hit(100, "Morse code: an encoding, not encryption, try --morse");
    else if (only(in, "01 \n")) hit(100, "Binary: an encoding, not encryption, try --binary");
    else if (((dig && unhex(in, &d)) || (!sp && a * 10 < (in.n - sp) * 9 && unbase64(in, &d))) && d.n) {
        if (good(d)) hit(100, "Not encrypted: the input is only %s encoded: \"%.40s\"", dig && unhex(in, &d) ? "hex" : "base64", d.p);
        else bytes(d);
    } else letters(in);
    printf("\nVulnerability: %d%% (%s)\n", top, top >= 80 ? "high" : top >= 40 ? "medium" : top > 0 ? "low" : "none found");
}
