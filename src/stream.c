#include "ld.h"

static Buf rc4(Buf in) {
    Buf k = keybytes(opt.key, "--key", NULL), o = decode(in, opt.format);
    u8 s[256], t;
    int j = 0, a = 0;
    for (int i = 0; i < 256; i++) s[i] = i;
    for (int i = 0; i < 256; i++) {
        j = (j + s[i] + k.p[i % k.n]) & 255;
        t = s[i]; s[i] = s[j]; s[j] = t;
    }
    calc("shuffle S[0..255] with key: j = j + S[i] + K[i] mod 256, swap S[i], S[j]");
    j = 0;
    for (size_t i = 0; i < o.n; i++) {
        a = (a + 1) & 255;
        j = (j + s[a]) & 255;
        t = s[a]; s[a] = s[j]; s[j] = t;
        u8 z = s[(s[a] + s[j]) & 255], c = o.p[i];
        o.p[i] = c ^ z;
        calc("i=%d j=%d k = S[S[i]+S[j]] = %02x, %02x xor %02x = %02x", a, j, z, c, z, o.p[i]);
    }
    return o;
}

static Buf xor(Buf in) {
    Buf o = decode(in, opt.format), k;
    if (opt.key) k = keybytes(opt.key, "--key", NULL);
    else {
        double best = -1e300;
        k = buf(1);
        for (int c = 0; c < 256; c++) {
            Buf t = buf(o.n);
            for (size_t i = 0; i < o.n; i++) t.p[i] = o.p[i] ^ c;
            double s = english(t);
            calc("try key %02x: score %.1f", c, s);
            if (s > best) best = s, k.p[0] = c;
        }
        note("best key: hex:%02x", k.p[0]);
    }
    if (is("otp") && k.n < o.n) die("one-time pad key must be at least %zu bytes", o.n);
    for (size_t i = 0; i < o.n; i++) {
        u8 c = o.p[i], z = k.p[i % k.n];
        o.p[i] = c ^ z;
        calc("%02x xor %02x = %02x", c, z, o.p[i]);
    }
    return o;
}

static void quarter(u32 *x, int a, int b, int c, int d) {
    x[a] += x[b]; x[d] = rol(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rol(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rol(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rol(x[b] ^ x[c], 7);
}

static void salsa(u32 *x, int a, int b, int c, int d) {
    x[b] ^= rol(x[a] + x[d], 7);
    x[c] ^= rol(x[b] + x[a], 9);
    x[d] ^= rol(x[c] + x[b], 13);
    x[a] ^= rol(x[d] + x[c], 18);
}

static void core(const u32 *s, u8 *out, int cha, int trace) {
    u32 x[16];
    memcpy(x, s, 64);
    if (trace) calc("state = %s", hex(s, 64));
    for (int r = 0; r < 10; r++) {
        for (int i = 0; i < 4; i++)
            if (cha) quarter(x, i, 4 + i, 8 + i, 12 + i);
            else salsa(x, i * 5, (i * 5 + 4) % 16, (i * 5 + 8) % 16, (i * 5 + 12) % 16);
        for (int i = 0; i < 4; i++)
            if (cha) quarter(x, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4);
            else salsa(x, i * 5, i * 4 + (i + 1) % 4, i * 4 + (i + 2) % 4, i * 4 + (i + 3) % 4);
        if (trace) calc("rounds %2d-%2d (add, xor, rotate) = %s", r * 2 + 1, r * 2 + 2, hex(x, 64));
    }
    for (int i = 0; i < 16; i++) wle(out + i * 4, x[i] + s[i]);
    if (trace) calc("keystream = rounds + state = %s", hex(out, 64));
}

static Buf arx(Buf in, Buf k, Buf n, u32 counter, int cha) {
    Buf o = buf(in.n);
    u32 s[16], c[4];
    u8 z[64];
    const char *sig = k.n == 32 ? "expand 32-byte k" : "expand 16-byte k";
    for (int i = 0; i < 4; i++) c[i] = le32((const u8 *)sig + i * 4);
    const u8 *k2 = k.p + k.n - 16;
    if (cha) {
        memcpy(s, c, 16);
        for (int i = 0; i < 4; i++) s[4 + i] = le32(k.p + i * 4), s[8 + i] = le32(k2 + i * 4);
        s[12] = counter;
        s[13] = 0;
        for (size_t i = 0; i < n.n / 4; i++) s[16 - n.n / 4 + i] = le32(n.p + i * 4);
    } else {
        for (int i = 0; i < 4; i++) s[i * 5] = c[i], s[1 + i] = le32(k.p + i * 4), s[11 + i] = le32(k2 + i * 4);
        s[6] = le32(n.p); s[7] = le32(n.p + 4);
        s[8] = counter; s[9] = 0;
    }
    int at = cha ? 12 : 8, wide = !cha || n.n != 12;
    for (size_t i = 0; i < in.n; i += 64) {
        core(s, z, cha, !i);
        size_t m = in.n - i < 64 ? in.n - i : 64;
        for (size_t j = 0; j < m; j++) o.p[i + j] = in.p[i + j] ^ z[j];
        calc("P%zu = C%zu xor keystream = %s", i / 64 + 1, i / 64 + 1, hex(o.p + i, m));
        if (!++s[at] && wide) s[at + 1]++;
    }
    return o;
}

static Buf chacha20(Buf in) {
    Buf k = keybytes(opt.key, "--key", (int[]){32, 16, 0});
    Buf n = keybytes(opt.iv, "--nonce", (int[]){12, 8, 16, 0});
    return arx(decode(in, opt.format), k, n, 0, 1);
}

static Buf salsa20(Buf in) {
    Buf k = keybytes(opt.key, "--key", (int[]){32, 16, 0});
    return arx(decode(in, opt.format), k, keybytes(opt.iv, "--nonce", (int[]){8, 0}), 0, 0);
}

static void absorb(mpz_t a, mpz_t r, mpz_t p, Buf m, int padded) {
    mpz_t t;
    mpz_init(t);
    for (size_t i = 0; i < m.n; i += 16) {
        size_t l = m.n - i < 16 ? m.n - i : 16;
        mpz_import(t, l, -1, 1, 0, 0, m.p + i);
        mpz_setbit(t, padded ? 128 : l * 8);
        mpz_add(a, a, t);
        mpz_mul(a, a, r);
        mpz_mod(a, a, p);
    }
}

static Buf chachapoly(Buf in) {
    Buf k = keybytes(opt.key, "--key", (int[]){32, 0});
    Buf n = keybytes(opt.iv, "--nonce", (int[]){12, 0});
    Buf c = decode(in, opt.format), aad = text(opt.aad ? opt.aad : ""), tag, len = buf(16);
    if (opt.tag) tag = keybytes(opt.tag, "--tag", (int[]){16, 0});
    else {
        if (c.n < 16) die("ciphertext is too short to hold a tag");
        c.n -= 16;
        tag = (Buf){c.p + c.n, 16};
    }
    int s = show;
    show = 0;
    Buf z = arx(buf(32), k, n, 0, 1);
    show = s;
    for (int i = 3; i < 16; i += 4) z.p[i] &= 15;
    for (int i = 4; i < 16; i += 4) z.p[i] &= 252;
    mpz_t a, r, p, t;
    mpz_inits(a, r, p, t, NULL);
    mpz_import(r, 16, -1, 1, 0, 0, z.p);
    mpz_setbit(p, 130);
    mpz_sub_ui(p, p, 5);
    absorb(a, r, p, aad, 1);
    absorb(a, r, p, c, 1);
    wle(len.p, aad.n);
    wle(len.p + 8, c.n);
    wle(len.p + 12, (u64)c.n >> 32);
    absorb(a, r, p, len, 1);
    mpz_import(t, 16, -1, 1, 0, 0, z.p + 16);
    mpz_add(a, a, t);
    mpz_fdiv_r_2exp(a, a, 128);
    u8 got[16] = {0};
    mpz_export(got, NULL, -1, 1, 0, 0, a);
    calc("a = (a + block) * r mod 2^130 - 5, tag = a + s = %s", hex(got, 16));
    if (!same(got, tag.p, 16)) die("authentication failed: wrong key, nonce, tag or modified data");
    return arx(c, k, n, 1, 1);
}

static Buf fernet(Buf in) {
    Buf k = keybytes(opt.key, "--key", (int[]){32, 0}), t;
    if (!unbase64(in, &t) || t.n < 73 || t.p[0] != 128 || (t.n - 57) % 16) die("not a Fernet token");
    u8 mac[32];
    hmac256((Buf){k.p, 16}, (Buf){t.p, t.n - 32}, mac);
    calc("signing key    = %s", hex(k.p, 16));
    calc("encryption key = %s", hex(k.p + 16, 16));
    calc("HMAC-SHA256(token) = %s", hex(mac, 32));
    if (!same(mac, t.p + t.n - 32, 32)) die("authentication failed: wrong key or modified token");
    return aes_cbc((Buf){k.p + 16, 16}, t.p + 9, (Buf){t.p + 25, t.n - 57});
}

const Cipher streams[] = {
    {"chacha20", "Stream ciphers", "--key 16/32 bytes, --nonce 8/12 bytes or 16 with counter", chacha20},
    {"chacha20-poly1305", "Stream ciphers", "--key 32 bytes, --nonce 12 bytes, [--tag] [--aad]", chachapoly},
    {"salsa20", "Stream ciphers", "--key 16/32 bytes, --nonce 8 bytes", salsa20},
    {"rc4", "Stream ciphers", "--key any length", rc4},
    {"xor", "Stream ciphers", "[--key any length], cracks a 1-byte key without it", xor},
    {"otp", "Stream ciphers", "--key as long as the message", xor},
    {"fernet", "Stream ciphers", "--key 32 bytes base64", fernet},
    {0}};
