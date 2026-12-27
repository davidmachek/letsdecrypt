#include "ld.h"
#include <strings.h>

static char *field(const char *name) {
    const char *s = need(opt.key, "--key");
    size_t n = strlen(name);
    for (const char *p = s; *p; p++) {
        if ((p > s && isalnum((u8)p[-1])) || strncmp(p, name, n)) continue;
        const char *q = p + n;
        while (*q == ' ') q++;
        if (*q++ != '=') continue;
        char *r = strdup(q);
        r[strcspn(r, ",;\n")] = 0;
        return r;
    }
    return NULL;
}

static int parse(mpz_t v, const char *s) {
    while (isspace((u8)*s)) s++;
    char *t = strdup(s);
    size_t n = strlen(t);
    while (n && isspace((u8)t[n - 1])) t[--n] = 0;
    int h = !strncasecmp(t, "0x", 2);
    return !mpz_set_str(v, t + 2 * h, h ? 16 : 10);
}

int keynum(mpz_t v, const char *name) {
    char *s = field(name);
    if (!s) return 0;
    if (!parse(v, s)) die("%s is not a number: '%s'", name, s);
    return 1;
}

static void must(mpz_t v, const char *name) {
    if (!keynum(v, name)) die("%s needs %s=... in --key (%s)", cur->name, name, cur->key);
}

static mpz_t *list(const char *s, size_t *n) {
    char *t = strdup(s);
    mpz_t *v = mem((strlen(s) + 1) * sizeof *v);
    *n = 0;
    for (char *q = strtok(t, " ,;()[]\r\n\t"); q; q = strtok(NULL, " ,;()[]\r\n\t")) {
        mpz_init(v[*n]);
        if (!parse(v[(*n)++], q)) die("'%s' is not a number", q);
    }
    if (!*n) die("%s expects numbers", cur->name);
    return v;
}

static Buf bytes(mpz_t n) {
    Buf o = buf(mpz_sizeinbase(n, 256));
    if (mpz_sgn(n)) mpz_export(o.p, NULL, 1, 1, 1, 0, n);
    return o;
}

static Buf join(mpz_t *m, size_t n) {
    size_t total = 1;
    int txt = !opt.number;
    for (size_t i = 0; i < n; i++) {
        Buf b = bytes(m[i]);
        if (!printable(b)) txt = 0;
        note("m%zu = %s", i + 1, big(m[i]));
        total += b.n + mpz_sizeinbase(m[i], 10) + 2;
    }
    Buf o = buf(total);
    o.n = 0;
    for (size_t i = 0; i < n; i++) {
        if (txt) {
            Buf b = bytes(m[i]);
            memcpy(o.p + o.n, b.p, b.n);
            o.n += b.n;
        } else {
            char *s = mpz_get_str(NULL, 10, m[i]);
            o.n += sprintf((char *)o.p + o.n, "%s%s", i ? " " : "", s);
        }
    }
    return o;
}

static void power(mpz_t r, mpz_t b, mpz_t e, mpz_t n) {
    if (show && mpz_sizeinbase(n, 2) <= 64) {
        mpz_t t;
        mpz_init_set_ui(t, 1);
        for (size_t i = mpz_sizeinbase(e, 2); i--;) {
            mpz_mul(t, t, t);
            mpz_mod(t, t, n);
            if (mpz_tstbit(e, i)) {
                mpz_mul(t, t, b);
                mpz_mod(t, t, n);
                calc("  bit 1: r = r^2 * %s mod %s = %s", big(b), big(n), big(t));
            } else calc("  bit 0: r = r^2 mod %s = %s", big(n), big(t));
        }
    }
    mpz_powm(r, b, e, n);
}

static void inverse(mpz_t r, mpz_t a, mpz_t n, const char *what) {
    if (!mpz_invert(r, a, n)) die("%s has no inverse", what);
}

static void prime(mpz_t p, const char *name) {
    if (mpz_cmp_ui(p, 2) < 0 || !mpz_probab_prime_p(p, 30)) die("%s is not prime", name);
}

int factor(mpz_t p, mpz_t q, mpz_t n) {
    mpz_t x, y, d, prod;
    mpz_inits(x, y, d, prod, NULL);
    if (mpz_cmp_ui(n, 4) < 0 || mpz_probab_prime_p(n, 30)) return 0;
    if (mpz_even_p(n)) { mpz_set_ui(p, 2); mpz_divexact(q, n, p); return 1; }
    mpz_sqrt(x, n);
    if (mpz_perfect_square_p(n)) { mpz_set(p, x); mpz_set(q, x); return 1; }
    mpz_add_ui(x, x, 1);
    for (int i = 0; i < 100000; i++) {
        mpz_mul(y, x, x);
        mpz_sub(y, y, n);
        if (mpz_perfect_square_p(y)) {
            mpz_sqrt(y, y);
            mpz_sub(p, x, y);
            mpz_add(q, x, y);
            if (mpz_cmp_ui(p, 1) > 0) return 1;
            break;
        }
        mpz_add_ui(x, x, 1);
    }
    for (int c = 1; c < 5; c++) {
        mpz_set_ui(x, 2);
        mpz_set_ui(y, 2);
        for (int i = 0; i < 30000; i++) {
            mpz_set_ui(prod, 1);
            mpz_t sx, sy;
            mpz_init_set(sx, x);
            mpz_init_set(sy, y);
            for (int pass = 0; pass < 2; pass++) {
                for (int j = 0; j < 256; j++) {
                    mpz_mul(x, x, x); mpz_add_ui(x, x, c); mpz_mod(x, x, n);
                    for (int k = 0; k < 2; k++) mpz_mul(y, y, y), mpz_add_ui(y, y, c), mpz_mod(y, y, n);
                    mpz_sub(d, x, y);
                    if (pass) { mpz_gcd(d, d, n); if (mpz_cmp_ui(d, 1)) break; }
                    else mpz_mul(prod, prod, d), mpz_mod(prod, prod, n);
                }
                if (pass) break;
                mpz_gcd(d, prod, n);
                if (!mpz_cmp_ui(d, 1)) break;
                mpz_set(x, sx);
                mpz_set(y, sy);
            }
            mpz_clears(sx, sy, NULL);
            if (!mpz_cmp_ui(d, 1)) continue;
            if (!mpz_cmp(d, n)) break;
            mpz_set(p, d);
            mpz_divexact(q, n, d);
            return 1;
        }
    }
    return 0;
}

static u8 *der(u8 **p, u8 *end, int *tag, size_t *n) {
    if (end - *p < 2) die("bad key file");
    *tag = *(*p)++;
    *n = *(*p)++;
    if (*n & 128) {
        int k = *n & 127;
        if (k > 4 || end - *p < k) die("bad key file");
        for (*n = 0; k--;) *n = *n << 8 | *(*p)++;
    }
    if ((size_t)(end - *p) < *n) die("bad key file");
    u8 *v = *p;
    *p += *n;
    return v;
}

static void pem(mpz_t n, mpz_t e, mpz_t d) {
    const char *s = strstr(opt.key, "-----BEGIN ");
    if (strstr(s, "ENCRYPTED")) die("the key file is password protected, run: openssl pkey -in key.pem -out plain.pem");
    if (!strstr(s, "PRIVATE KEY")) die("a private key is needed for decryption");
    if (strstr(s, "OPENSSH")) die("OpenSSH key format, convert it with: ssh-keygen -p -m PEM -f copy_of_key");
    const char *b = strstr(s + 11, "-----");
    const char *f = b ? strstr(b + 5, "-----END") : NULL;
    Buf k;
    if (!f || !unbase64((Buf){(u8 *)b + 5, f - b - 5}, &k)) die("bad key file");
    int tag;
    size_t l;
    u8 *p = k.p, *v = der(&p, k.p + k.n, &tag, &l), *end = v + l;
    if (tag != 0x30) die("bad key file");
    p = v;
    der(&p, end, &tag, &l);
    u8 *save = p;
    v = der(&p, end, &tag, &l);
    if (tag == 0x30) {
        static const u8 oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01};
        if (l < 11 || memcmp(v + 2, oid, 9)) die("not an RSA key");
        v = der(&p, end, &tag, &l);
        p = v;
        end = v + l;
        v = der(&p, end, &tag, &l);
        if (tag != 0x30) die("bad key file");
        p = v;
        end = v + l;
        der(&p, end, &tag, &l);
        save = p;
    }
    p = save;
    mpz_ptr out[] = {n, e, d};
    for (int i = 0; i < 3; i++) {
        v = der(&p, end, &tag, &l);
        if (tag != 2) die("not an RSA key");
        mpz_import(out[i], l, 1, 1, 1, 0, v);
    }
}

static void mgf(u8 *out, size_t n, const u8 *seed, size_t sl, int h) {
    Buf t = buf(sl + 4);
    u8 d[32];
    memcpy(t.p, seed, sl);
    for (size_t i = 0; i < n; i++) {
        if (i % h == 0) {
            wbe(t.p + sl, i / h);
            if (h == 20) sha1(t.p, t.n, d);
            else sha256(t.p, t.n, d);
        }
        out[i] ^= d[i % h];
    }
}

static int oaep(Buf em, int h, Buf *out) {
    if (em.n < (size_t)(2 * h + 2) || em.p[0]) return 0;
    Buf t = buf(em.n);
    memcpy(t.p, em.p, em.n);
    u8 *seed = t.p + 1, *db = seed + h, lh[32];
    size_t n = em.n - h - 1, i = h;
    mgf(seed, h, db, n, h);
    mgf(db, n, seed, h, h);
    if (h == 20) sha1((u8 *)"", 0, lh);
    else sha256((u8 *)"", 0, lh);
    if (!same(db, lh, h)) return 0;
    while (i < n && !db[i]) i++;
    if (i == n || db[i] != 1) return 0;
    calc("OAEP: seed = maskedSeed xor MGF(maskedDB), DB = maskedDB xor MGF(seed)");
    *out = (Buf){db + i + 1, n - i - 1};
    return 1;
}

static int pkcs1(Buf em, Buf *out) {
    size_t i = 2;
    if (em.n < 11 || em.p[0] || em.p[1] != 2) return 0;
    while (i < em.n && em.p[i]) i++;
    if (i == em.n || i < 10) return 0;
    calc("PKCS#1: 00 02 random 00 message, remove first %zu bytes", i + 1);
    *out = (Buf){em.p + i + 1, em.n - i - 1};
    return 1;
}

static Buf rsa_file(Buf in, mpz_t n, mpz_t d) {
    Buf c = decode(in, opt.format), o = {0};
    size_t k = (mpz_sizeinbase(n, 2) + 7) / 8, total = 0;
    const char *m = opt.mode;
    int sha = !opt.hash ? 0 : !strcmp(opt.hash, "sha1") ? 20 : !strcmp(opt.hash, "sha256") ? 32 : -1;
    if (sha < 0) die("unknown hash '%s' (sha1, sha256)", opt.hash);
    if (m && strcmp(m, "oaep") && strcmp(m, "pkcs1") && strcmp(m, "raw")) die("unknown mode '%s' (oaep, pkcs1, raw)", m);
    if (!c.n || c.n % k) die("ciphertext must be a multiple of %zu bytes, got %zu", k, c.n);
    Buf all = buf(c.n);
    mpz_t x;
    mpz_init(x);
    for (size_t i = 0; i < c.n; i += k) {
        mpz_import(x, k, 1, 1, 1, 0, c.p + i);
        if (mpz_cmp(x, n) >= 0) die("ciphertext is larger than n: wrong key");
        calc("c = %s", big(x));
        mpz_powm(x, x, d, n);
        calc("m = c^d mod n = %s", big(x));
        Buf em = buf(k), r = bytes(x);
        if (mpz_sgn(x)) memcpy(em.p + k - r.n, r.p, r.n);
        int ok = 0;
        if (m && !strcmp(m, "raw")) o = em, ok = 1;
        if (!ok && (!m || !strcmp(m, "oaep"))) ok = (sha != 32 && oaep(em, 20, &o)) || (sha != 20 && oaep(em, 32, &o));
        if (!ok && (!m || !strcmp(m, "pkcs1"))) ok = pkcs1(em, &o);
        if (!ok) die("bad padding: wrong key or padding (try --mode raw)");
        memcpy(all.p + total, o.p, o.n);
        total += o.n;
    }
    all.n = total;
    return all;
}

static Buf rsa(Buf in) {
    mpz_t n, e, d, p, q, phi, g;
    mpz_inits(n, e, d, p, q, phi, g, NULL);
    need(opt.key, "--key or --private-key");
    if (strstr(opt.key, "-----BEGIN ")) {
        pem(n, e, d);
        if (mpz_sgn(n) <= 0) die("bad key file");
        calc("n = %s", big(n));
        calc("d = %s", big(d));
        return rsa_file(in, n, d);
    }
    int hp = keynum(p, "p"), hq = keynum(q, "q"), hn = keynum(n, "n"), hd = keynum(d, "d");
    if (hp != hq && hn) {
        if (mpz_sgn(hp ? p : q) <= 0 || !mpz_divisible_p(n, hp ? p : q)) die("p or q does not divide n");
        mpz_divexact(hp ? q : p, n, hp ? p : q);
        hp = hq = 1;
    }
    if (!hn && !(hp && hq)) die("rsa needs %s", cur->key);
    if (!hd) {
        must(e, "e");
        if (!hp) {
            calc("no d, p or q: factor n");
            if (!factor(p, q, n)) die("n = %s is too hard to factor, give d or p and q", big(n));
            note("factored: p = %s, q = %s", big(p), big(q));
        }
        prime(p, "p");
        prime(q, "q");
        mpz_mul(g, p, q);
        if (hn && mpz_cmp(g, n)) die("p * q is not n");
        mpz_set(n, g);
        calc("n = p * q = %s * %s = %s", big(p), big(q), big(n));
        mpz_sub_ui(phi, p, 1);
        mpz_sub_ui(g, q, 1);
        if (!mpz_cmp(p, q)) mpz_set(g, p);
        mpz_mul(phi, phi, g);
        calc("phi = (p - 1) * %s = %s", mpz_cmp(p, q) ? "(q - 1)" : "p", big(phi));
        inverse(d, e, phi, "e");
        calc("d = e^-1 mod phi = %s^-1 mod %s = %s", big(e), big(phi), big(d));
    } else if (!hn) mpz_mul(n, p, q);
    if (mpz_cmp_ui(n, 1) <= 0 || mpz_sgn(d) < 0) die("bad key values");
    size_t k;
    mpz_t *c = list((char *)in.p, &k);
    for (size_t i = 0; i < k; i++) {
        if (mpz_sgn(c[i]) < 0 || mpz_cmp(c[i], n) >= 0) die("ciphertext must be between 0 and n - 1");
        calc("m = c^d mod n = %s^%s mod %s", big(c[i]), big(d), big(n));
        power(c[i], c[i], d, n);
        calc("m = %s", big(c[i]));
    }
    return join(c, k);
}

static Buf elgamal(Buf in) {
    mpz_t p, x, s;
    size_t k;
    mpz_inits(p, x, s, NULL);
    must(p, "p");
    must(x, "x");
    prime(p, "p");
    if (mpz_sgn(x) < 0) die("x must not be negative");
    mpz_t *c = list((char *)in.p, &k);
    if (k % 2) die("elgamal expects pairs c1,c2");
    for (size_t i = 0; i < k / 2; i++) {
        calc("s = c1^x mod p = %s^%s mod %s", big(c[i * 2]), big(x), big(p));
        power(s, c[i * 2], x, p);
        calc("s = %s", big(s));
        inverse(s, s, p, "s");
        calc("s^-1 mod p = %s", big(s));
        mpz_mul(s, s, c[i * 2 + 1]);
        mpz_mod(s, s, p);
        calc("m = c2 * s^-1 mod p = %s", big(s));
        mpz_set(c[i], s);
    }
    return join(c, k / 2);
}

static void primes(mpz_t p, mpz_t q, mpz_t n) {
    must(p, "p");
    must(q, "q");
    prime(p, "p");
    prime(q, "q");
    if (!mpz_cmp(p, q)) die("p and q must differ");
    mpz_mul(n, p, q);
    calc("n = p * q = %s", big(n));
}

static Buf rabin(Buf in) {
    mpz_t p, q, n, a, b, u, v, t, m[4];
    size_t k;
    mpz_inits(p, q, n, a, b, u, v, t, NULL);
    primes(p, q, n);
    if (mpz_fdiv_ui(p, 4) != 3 || mpz_fdiv_ui(q, 4) != 3) die("p and q must be 3 mod 4");
    mpz_t *c = list((char *)in.p, &k);
    if (k != 1) die("rabin expects one number");
    if (mpz_legendre(c[0], p) < 0 || mpz_legendre(c[0], q) < 0) die("ciphertext is not a square mod n: wrong key");
    mpz_add_ui(t, p, 1);
    mpz_fdiv_q_2exp(t, t, 2);
    mpz_powm(a, c[0], t, p);
    calc("mp = c^((p + 1) / 4) mod p = %s", big(a));
    mpz_add_ui(t, q, 1);
    mpz_fdiv_q_2exp(t, t, 2);
    mpz_powm(b, c[0], t, q);
    calc("mq = c^((q + 1) / 4) mod q = %s", big(b));
    inverse(u, p, q, "p");
    inverse(v, q, p, "q");
    mpz_mul(u, u, p);
    mpz_mul(u, u, b);
    mpz_mul(v, v, q);
    mpz_mul(v, v, a);
    calc("combine with CRT: m = +-mp * q * q^-1 +- mq * p * p^-1 mod n");
    for (int i = 0; i < 4; i++) {
        mpz_init(m[i]);
        if (i & 1) mpz_sub(m[i], v, u);
        else mpz_add(m[i], v, u);
        if (i & 2) mpz_neg(m[i], m[i]);
        mpz_mod(m[i], m[i], n);
        calc("root %d = %s", i + 1, big(m[i]));
    }
    note("rabin has 4 possible answers");
    opt.number = 1;
    return join(m, 4);
}

static Buf paillier(Buf in) {
    mpz_t p, q, n, g, l, u, n2;
    size_t k;
    mpz_inits(p, q, n, g, l, u, n2, NULL);
    primes(p, q, n);
    mpz_add_ui(g, n, 1);
    keynum(g, "g");
    mpz_mul(n2, n, n);
    mpz_sub_ui(l, p, 1);
    mpz_sub_ui(u, q, 1);
    mpz_lcm(l, l, u);
    calc("lambda = lcm(p - 1, q - 1) = %s", big(l));
    mpz_powm(u, g, l, n2);
    mpz_sub_ui(u, u, 1);
    mpz_fdiv_q(u, u, n);
    inverse(u, u, n, "L(g^lambda)");
    calc("mu = ((g^lambda mod n^2 - 1) / n)^-1 mod n = %s", big(u));
    mpz_t *c = list((char *)in.p, &k);
    for (size_t i = 0; i < k; i++) {
        mpz_powm(c[i], c[i], l, n2);
        calc("c^lambda mod n^2 = %s", big(c[i]));
        mpz_sub_ui(c[i], c[i], 1);
        if (!mpz_divisible_p(c[i], n)) die("not a valid ciphertext for this key");
        mpz_divexact(c[i], c[i], n);
        mpz_mul(c[i], c[i], u);
        mpz_mod(c[i], c[i], n);
        calc("m = (c^lambda - 1) / n * mu mod n = %s", big(c[i]));
    }
    return join(c, k);
}

static Buf frombits(const u8 *b, size_t n) {
    Buf o = buf((n + 7) / 8);
    if (n % 8 || opt.number) {
        o = buf(n);
        for (size_t i = 0; i < n; i++) o.p[i] = b[i] + '0';
        return o;
    }
    for (size_t i = 0; i < n; i++) o.p[i / 8] = o.p[i / 8] << 1 | b[i];
    return o;
}

static Buf goldwasser(Buf in) {
    mpz_t p, q, n;
    size_t k;
    mpz_inits(p, q, n, NULL);
    primes(p, q, n);
    if (mpz_even_p(p) || mpz_even_p(q)) die("p and q must be odd");
    mpz_t *c = list((char *)in.p, &k);
    u8 *b = mem(k);
    for (size_t i = 0; i < k; i++) {
        b[i] = mpz_legendre(c[i], p) != 1;
        calc("%s^((p - 1) / 2) mod p = %s -> bit %d", big(c[i]), b[i] ? "-1" : "1", b[i]);
    }
    return frombits(b, k);
}

static Buf knapsack(Buf in) {
    mpz_t q, r, s;
    size_t k, w;
    mpz_inits(q, r, s, NULL);
    must(q, "q");
    must(r, "r");
    char *f = field("w");
    if (!f) die("merkle-hellman needs %s", cur->key);
    mpz_t *v = list(f, &w), *c = list((char *)in.p, &k);
    for (size_t i = 0; i < w; i++) {
        if (mpz_cmp(v[i], s) <= 0) die("w must be superincreasing");
        mpz_add(s, s, v[i]);
    }
    if (mpz_cmp(q, s) <= 0) die("q must be larger than the sum of w");
    inverse(r, r, q, "r");
    calc("r^-1 mod q = %s", big(r));
    u8 *b = mem(k * w);
    for (size_t i = 0; i < k; i++) {
        mpz_mul(s, c[i], r);
        mpz_mod(s, s, q);
        calc("s = %s * r^-1 mod q = %s", big(c[i]), big(s));
        for (size_t j = w; j--;) {
            b[i * w + j] = mpz_cmp(s, v[j]) >= 0;
            if (!b[i * w + j]) continue;
            mpz_sub(s, s, v[j]);
            calc("s - %s = %s -> bit %zu = 1", big(v[j]), big(s), j + 1);
        }
        if (mpz_sgn(s)) die("sum does not match: wrong key");
    }
    return frombits(b, k * w);
}

typedef struct { mpz_t x, y; int inf; } Point;

static void padd(Point *r, Point *a, Point *b, mpz_t p, mpz_t ca) {
    mpz_t l, t, x;
    if (a->inf || b->inf) {
        Point *s = a->inf ? b : a;
        mpz_set(r->x, s->x);
        mpz_set(r->y, s->y);
        r->inf = s->inf;
        return;
    }
    mpz_inits(l, t, x, NULL);
    if (!mpz_cmp(a->x, b->x)) {
        mpz_add(t, a->y, b->y);
        if (mpz_divisible_p(t, p)) { r->inf = 1; return; }
        mpz_mul(l, a->x, a->x);
        mpz_mul_ui(l, l, 3);
        mpz_add(l, l, ca);
    } else {
        mpz_sub(l, b->y, a->y);
        mpz_sub(t, b->x, a->x);
    }
    inverse(t, t, p, "slope");
    mpz_mul(l, l, t);
    mpz_mod(l, l, p);
    mpz_mul(x, l, l);
    mpz_sub(x, x, a->x);
    mpz_sub(x, x, b->x);
    mpz_mod(x, x, p);
    mpz_sub(t, a->x, x);
    mpz_mul(t, t, l);
    mpz_sub(t, t, a->y);
    mpz_mod(r->y, t, p);
    mpz_set(r->x, x);
    r->inf = 0;
    mpz_clears(l, t, x, NULL);
}

static Buf ecelgamal(Buf in) {
    mpz_t p, a, b, d, t, u;
    size_t k;
    mpz_inits(p, a, b, d, t, u, NULL);
    must(p, "p");
    must(a, "a");
    must(b, "b");
    must(d, "d");
    prime(p, "p");
    if (mpz_cmp_ui(p, 3) <= 0 || mpz_sgn(d) < 0) die("bad key values");
    mpz_t *c = list((char *)in.p, &k);
    if (k % 4) die("ec-elgamal expects x1,y1,x2,y2");
    for (size_t i = 0; i < k; i += 2) {
        mpz_mul(t, c[i], c[i]);
        mpz_add(t, t, a);
        mpz_mul(t, t, c[i]);
        mpz_add(t, t, b);
        mpz_mul(u, c[i + 1], c[i + 1]);
        if (!mpz_congruent_p(t, u, p)) die("point %zu is not on the curve y^2 = x^3 + ax + b", i / 2 + 1);
        mpz_mod(c[i], c[i], p);
        mpz_mod(c[i + 1], c[i + 1], p);
    }
    for (size_t i = 0; i < k / 4; i++) {
        Point s = {.inf = 1}, q = {.inf = 0}, m = {.inf = 0};
        mpz_inits(s.x, s.y, q.x, q.y, m.x, m.y, NULL);
        mpz_set(q.x, c[i * 4]);
        mpz_set(q.y, c[i * 4 + 1]);
        mpz_set(m.x, c[i * 4 + 2]);
        mpz_set(m.y, c[i * 4 + 3]);
        int small = mpz_sizeinbase(p, 2) <= 64;
        for (size_t j = mpz_sizeinbase(d, 2); j--;) {
            padd(&s, &s, &s, p, a);
            if (mpz_tstbit(d, j)) padd(&s, &s, &q, p, a);
            if (small && !s.inf) calc("bit %d: S = 2S%s = (%s, %s)", mpz_tstbit(d, j), mpz_tstbit(d, j) ? " + C1" : "", big(s.x), big(s.y));
        }
        if (!s.inf) calc("S = d * C1 = (%s, %s)", big(s.x), big(s.y)), mpz_neg(s.y, s.y), mpz_mod(s.y, s.y, p);
        padd(&m, &m, &s, p, a);
        if (m.inf) die("result is the point at infinity");
        calc("M = C2 - S = (%s, %s)", big(m.x), big(m.y));
        note("M = (%s, %s), message is x", big(m.x), big(m.y));
        mpz_set(c[i], m.x);
    }
    return join(c, k / 4);
}

#define P(n, k, f) {n, "Public-key ciphers", k, f}
const Cipher publics[] = {
    P("rsa", "--private-key file.pem or --key n=,d= | p=,q=,e= | n=,e= (factors small n)", rsa),
    P("elgamal", "--key p=,x= with message c1,c2", elgamal),
    P("ec-elgamal", "--key p=,a=,b=,d= with message x1,y1,x2,y2", ecelgamal),
    P("rabin", "--key p=,q=", rabin),
    P("paillier", "--key p=,q=[,g=]", paillier),
    P("goldwasser-micali", "--key p=,q= with one number per bit", goldwasser),
    P("merkle-hellman", "--key \"w=2 7 11,q=,r=\"", knapsack),
    {0}};
