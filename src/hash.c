#include "ld.h"

static Buf pad(const u8 *p, size_t n) {
    Buf b = buf((n + 72) / 64 * 64);
    memcpy(b.p, p, n);
    b.p[n] = 128;
    wbe(b.p + b.n - 8, (u64)n >> 29);
    wbe(b.p + b.n - 4, n << 3);
    return b;
}

void sha1(const u8 *p, size_t n, u8 *out) {
    u32 h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}, w[80];
    Buf m = pad(p, n);
    for (size_t o = 0; o < m.n; o += 64) {
        for (int i = 0; i < 80; i++)
            w[i] = i < 16 ? be32(m.p + o + i * 4) : rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            u32 f = i < 20 ? (b & c) | (~b & d) : i < 40 || i >= 60 ? b ^ c ^ d : (b & c) | (b & d) | (c & d);
            u32 k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
            u32 t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) wbe(out + i * 4, h[i]);
}

static u32 K[64], H[8];

static u32 root(int p, int cube) {
    mpz_t x, y;
    mpz_inits(x, y, NULL);
    mpz_set_ui(x, p);
    mpz_mul_2exp(x, x, cube ? 96 : 64);
    mpz_root(y, x, cube ? 3 : 2);
    mpz_fdiv_r_2exp(y, y, 32);
    return mpz_get_ui(y);
}

void sha256(const u8 *p, size_t n, u8 *out) {
    for (int q = 2, c = 0; !K[63] && c < 64; q++) {
        int prime = 1;
        for (int d = 2; d * d <= q; d++) if (q % d == 0) prime = 0;
        if (!prime) continue;
        if (c < 8) H[c] = root(q, 0);
        K[c++] = root(q, 1);
    }
    u32 h[8], v[8], w[64];
    memcpy(h, H, 32);
    Buf m = pad(p, n);
    for (size_t o = 0; o < m.n; o += 64) {
        for (int i = 0; i < 64; i++) {
            if (i < 16) { w[i] = be32(m.p + o + i * 4); continue; }
            u32 a = w[i - 15], b = w[i - 2];
            w[i] = w[i - 16] + (ror(a, 7) ^ ror(a, 18) ^ a >> 3) + w[i - 7] + (ror(b, 17) ^ ror(b, 19) ^ b >> 10);
        }
        memcpy(v, h, 32);
        for (int i = 0; i < 64; i++) {
            u32 e = v[4], a = v[0];
            u32 t = v[7] + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & v[5]) ^ (~e & v[6])) + K[i] + w[i];
            u32 s = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & v[1]) ^ (a & v[2]) ^ (v[1] & v[2]));
            memmove(v + 1, v, 28);
            v[4] += t;
            v[0] = t + s;
        }
        for (int i = 0; i < 8; i++) h[i] += v[i];
    }
    for (int i = 0; i < 8; i++) wbe(out + i * 4, h[i]);
}

void hmac256(Buf key, Buf msg, u8 *out) {
    u8 k[64] = {0};
    if (key.n > 64) sha256(key.p, key.n, k);
    else memcpy(k, key.p, key.n);
    Buf a = buf(64 + msg.n), b = buf(96);
    for (int i = 0; i < 64; i++) a.p[i] = k[i] ^ 0x36, b.p[i] = k[i] ^ 0x5c;
    memcpy(a.p + 64, msg.p, msg.n);
    sha256(a.p, a.n, b.p + 64);
    sha256(b.p, 96, out);
}

int same(const u8 *a, const u8 *b, size_t n) {
    u8 d = 0;
    while (n--) d |= *a++ ^ *b++;
    return !d;
}
