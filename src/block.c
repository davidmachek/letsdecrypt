#include "ld.h"

typedef struct {
    const char *name;
    int size, keys[5];
    void (*init)(const u8 *k, int n);
    void (*enc)(u8 *b);
    void (*dec)(u8 *b);
} Block;

static int trace;
#define T(...) do { if (trace) calc(__VA_ARGS__); } while (0)

static u8 gmul(int a, int b, int poly) {
    int r = 0;
    for (; b; b >>= 1) {
        if (b & 1) r ^= a;
        a <<= 1;
        if (a & 256) a ^= poly;
    }
    return r;
}

static u8 ginv(int a, int poly) {
    int r = 1;
    for (int i = 0; i < 254; i++) r = gmul(r, a, poly);
    return r;
}

static u8 sbox[256], inv[256], ark[240];
static int rounds;

static void aes_init(const u8 *k, int n) {
    for (int i = 0; i < 256; i++) {
        int x = ginv(i, 0x11b), y = x | x << 8;
        sbox[i] = x ^ y >> 4 ^ y >> 5 ^ y >> 6 ^ y >> 7 ^ 99;
        inv[sbox[i]] = i;
    }
    rounds = n / 4 + 6;
    memcpy(ark, k, n);
    for (int i = n, rc = 1; i < 16 * (rounds + 1); i += 4) {
        u8 t[4];
        memcpy(t, ark + i - 4, 4);
        if (i % n == 0) {
            u8 f = t[0];
            t[0] = sbox[t[1]] ^ rc; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[f];
            rc = gmul(rc, 2, 0x11b);
        } else if (n == 32 && i % n == 16)
            for (int j = 0; j < 4; j++) t[j] = sbox[t[j]];
        for (int j = 0; j < 4; j++) ark[i + j] = ark[i + j - n] ^ t[j];
    }
}

static void add(u8 *b, int r) { for (int i = 0; i < 16; i++) b[i] ^= ark[r * 16 + i]; }

static void mix(u8 *b, int a0, int a1, int a2, int a3) {
    int m[] = {a0, a1, a2, a3};
    for (int c = 0; c < 16; c += 4) {
        u8 t[4] = {0};
        for (int i = 0; i < 4; i++)
            for (int j = 0; j < 4; j++) t[i] ^= gmul(b[c + j], m[mod(j - i, 4)], 0x11b);
        memcpy(b + c, t, 4);
    }
}

static void aes_enc(u8 *b) {
    u8 t[16];
    add(b, 0);
    T("xor K0 = %s", hex(b, 16));
    for (int r = 1; r <= rounds; r++) {
        for (int i = 0; i < 16; i++) t[i] = sbox[b[(i + 4 * (i % 4)) % 16]];
        memcpy(b, t, 16);
        if (r < rounds) mix(b, 2, 3, 1, 1);
        add(b, r);
        T("round %2d: SubBytes, ShiftRows,%s xor K%d = %s", r, r < rounds ? " MixColumns," : "", r, hex(b, 16));
    }
}

static void aes_dec(u8 *b) {
    u8 t[16];
    add(b, rounds);
    T("xor K%d = %s", rounds, hex(b, 16));
    for (int r = rounds - 1; r >= 0; r--) {
        for (int i = 0; i < 16; i++) t[(i + 4 * (i % 4)) % 16] = b[i];
        for (int i = 0; i < 16; i++) b[i] = inv[t[i]];
        T("round %2d: InvShiftRows    = %s", rounds - r, hex(t, 16));
        T("          InvSubBytes     = %s", hex(b, 16));
        add(b, r);
        T("          xor K%-2d         = %s", r, hex(b, 16));
        if (!r) break;
        mix(b, 14, 11, 13, 9);
        T("          InvMixColumns   = %s", hex(b, 16));
    }
}

static const u8 IP[] = {58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7};
static const u8 PP[] = {16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25};
static const u8 PC1[] = {57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4};
static const u8 PC2[] = {14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32};
static const char *DS[] = {
    "E4D12FB83A6C5907 0F74E2D1A6CB9538 41E8D62BFC973A50 FC8249175B3EA06D",
    "F18E6B34972DC05A 3D47F28EC01A69B5 0E7BA4D158C6932F D8A13F42B67C05E9",
    "A09E63F51DC7B428 D709346A285ECBF1 D6498F30B12C5AE7 1AD069874FE3B52C",
    "7DE3069A1285BC4F D8B56F03472C1AE9 A690CB7DF13E5284 3F06A1D8945BC72E",
    "2C417AB6853FD0E9 EB2C47D150FA3986 421BAD78F9C5630E B8C71E2D6F09A453",
    "C1AF92680D34E75B AF427C9561DE0B38 9EF528C3704A1DB6 432C95FABE17608D",
    "4B2EF08D3C975A61 D0B7491AE35C2F86 14BDC37EAF680592 6BD814A7950FE23C",
    "D2846FB1A93E50C7 1FD8A374C56B0E92 7B419CE206ADF358 21E74A8DFC90356B"};
static u8 dsb[8][64];
static u64 dk[3][16];
static int triple;

static u64 perm(u64 x, const u8 *t, int n, int w) {
    u64 r = 0;
    for (int i = 0; i < n; i++) r = r << 1 | (x >> (w - t[i]) & 1);
    return r;
}

static u64 rd64(const u8 *p) { return (u64)be32(p) << 32 | be32(p + 4); }
static void wr64(u8 *p, u64 x) { wbe(p, x >> 32); wbe(p + 4, x); }

static void des_init(const u8 *k, int n) {
    for (int s = 0; s < 8; s++) {
        int i = 0;
        for (const char *q = DS[s]; *q; q++)
            if (*q != ' ') dsb[s][i++] = *q <= '9' ? *q - '0' : *q - 'A' + 10;
    }
    triple = n > 8;
    for (int j = 0; j < 3; j++) {
        u64 cd = perm(rd64(k + j * 8 % n), PC1, 56, 64);
        u32 c = cd >> 28, d = cd & 0xfffffff;
        for (int r = 0; r < 16; r++) {
            int s = r < 2 || r == 8 || r == 15 ? 1 : 2;
            c = (c << s | c >> (28 - s)) & 0xfffffff;
            d = (d << s | d >> (28 - s)) & 0xfffffff;
            dk[j][r] = perm((u64)c << 28 | d, PC2, 48, 56);
        }
    }
}

static u64 des1(u64 x, const u64 *k, int dec) {
    x = perm(x, IP, 64, 64);
    u32 l = x >> 32, r = x;
    T("IP: L = %08x, R = %08x", l, r);
    for (int i = 0; i < 16; i++) {
        u64 key = k[dec ? 15 - i : i];
        u32 f = 0;
        for (int s = 0; s < 8; s++) {
            int v = (rol(r, 5 + 4 * s) & 63) ^ (key >> (42 - 6 * s) & 63);
            f = f << 4 | dsb[s][(v & 32) | (v & 1) << 4 | (v >> 1 & 15)];
        }
        f = perm(f, PP, 32, 32);
        u32 t = l ^ f;
        l = r;
        r = t;
        T("round %2d: R = L xor F(R, K%d) = %08x", i + 1, dec ? 16 - i : i + 1, r);
    }
    x = (u64)r << 32 | l;
    u64 o = 0;
    for (int i = 0; i < 64; i++) o |= (x >> (63 - i) & 1) << (64 - IP[i]);
    T("swap and IP^-1 = %016lx", (unsigned long)o);
    return o;
}

static void des_enc(u8 *b) {
    u64 x = des1(rd64(b), dk[0], 0);
    if (triple) x = des1(des1(x, dk[1], 1), dk[2], 0);
    wr64(b, x);
}

static void des_dec(u8 *b) {
    u64 x = rd64(b);
    if (triple) x = des1(des1(x, dk[2], 1), dk[1], 0);
    wr64(b, des1(x, dk[0], 1));
}

static u32 bp[1042];

static void atan_inv(mpz_t r, int x, int prec) {
    mpz_t t, u;
    mpz_inits(t, u, NULL);
    mpz_setbit(t, prec);
    mpz_fdiv_q_ui(t, t, x);
    mpz_set(r, t);
    for (int i = 3; mpz_sgn(t); i += 2) {
        mpz_fdiv_q_ui(t, t, x * x);
        mpz_fdiv_q_ui(u, t, i);
        if (i & 2) mpz_sub(r, r, u);
        else mpz_add(r, r, u);
    }
}

static u32 bff(u32 x) {
    const u32 *s = bp + 18;
    return ((s[x >> 24] + s[256 + (x >> 16 & 255)]) ^ s[512 + (x >> 8 & 255)]) + s[768 + (x & 255)];
}

static void bf(u32 *l, u32 *r, int dec) {
    for (int i = 0; i < 16; i++) {
        *l ^= bp[dec ? 17 - i : i];
        u32 t = *r ^ bff(*l);
        *r = *l;
        *l = t;
        T("round %2d: L = R xor F(L xor P%d) = %08x, R = %08x", i + 1, dec ? 18 - i : i + 1, *l, *r);
    }
    u32 t = *l;
    *l = *r ^ bp[dec ? 0 : 17];
    *r = t ^ bp[dec ? 1 : 16];
    T("final xor: L = %08x, R = %08x", *l, *r);
}

static void bf_init(const u8 *k, int n) {
    int prec = 1042 * 32 + 64;
    mpz_t a, b;
    mpz_inits(a, b, NULL);
    atan_inv(a, 5, prec);
    atan_inv(b, 239, prec);
    mpz_mul_ui(a, a, 16);
    mpz_submul_ui(a, b, 4);
    mpz_fdiv_q_2exp(a, a, 64);
    mpz_fdiv_r_2exp(a, a, 1042 * 32);
    size_t c, pad = 1042 - (mpz_sizeinbase(a, 2) + 31) / 32;
    mpz_export(bp + pad, &c, 1, 4, 0, 0, a);
    for (int i = 0, j = 0; i < 18; i++) {
        u32 w = 0;
        for (int q = 0; q < 4; q++, j++) w = w << 8 | k[j % n];
        bp[i] ^= w;
    }
    int s = trace;
    trace = 0;
    u32 l = 0, r = 0;
    for (int i = 0; i < 1042; i += 2) {
        bf(&l, &r, 0);
        bp[i] = l;
        bp[i + 1] = r;
    }
    trace = s;
}

static void bf_run(u8 *b, int dec) {
    u32 l = be32(b), r = be32(b + 4);
    bf(&l, &r, dec);
    wbe(b, l);
    wbe(b + 4, r);
}
static void bf_enc(u8 *b) { bf_run(b, 0); }
static void bf_dec(u8 *b) { bf_run(b, 1); }

static u32 tk[4];

static void tea_init(const u8 *k, int n) { for (int i = 0; i < n / 4; i++) tk[i] = be32(k + i * 4); }

static void tea_enc(u8 *b) {
    u32 y = be32(b), z = be32(b + 4), s = 0;
    for (int i = 0; i < 32; i++) {
        s += 0x9e3779b9;
        y += ((z << 4) + tk[0]) ^ (z + s) ^ ((z >> 5) + tk[1]);
        z += ((y << 4) + tk[2]) ^ (y + s) ^ ((y >> 5) + tk[3]);
        T("round %2d: sum = %08x, y = %08x, z = %08x", i + 1, s, y, z);
    }
    wbe(b, y);
    wbe(b + 4, z);
}

static void tea_dec(u8 *b) {
    u32 y = be32(b), z = be32(b + 4), s = 0xc6ef3720;
    T("z -= (y<<4)+K2 ^ y+sum ^ (y>>5)+K3, y -= (z<<4)+K0 ^ z+sum ^ (z>>5)+K1");
    for (int i = 0; i < 32; i++) {
        z -= ((y << 4) + tk[2]) ^ (y + s) ^ ((y >> 5) + tk[3]);
        y -= ((z << 4) + tk[0]) ^ (z + s) ^ ((z >> 5) + tk[1]);
        T("round %2d: sum = %08x, z = %08x, y = %08x", i + 1, s, z, y);
        s -= 0x9e3779b9;
    }
    wbe(b, y);
    wbe(b + 4, z);
}

static void xtea_enc(u8 *b) {
    u32 y = be32(b), z = be32(b + 4), s = 0;
    for (int i = 0; i < 32; i++) {
        y += (((z << 4) ^ (z >> 5)) + z) ^ (s + tk[s & 3]);
        s += 0x9e3779b9;
        z += (((y << 4) ^ (y >> 5)) + y) ^ (s + tk[s >> 11 & 3]);
        T("round %2d: sum = %08x, y = %08x, z = %08x", i + 1, s, y, z);
    }
    wbe(b, y);
    wbe(b + 4, z);
}

static void xtea_dec(u8 *b) {
    u32 y = be32(b), z = be32(b + 4), s = 0xc6ef3720;
    T("z -= ((y<<4 ^ y>>5) + y) ^ (sum + K), y -= ((z<<4 ^ z>>5) + z) ^ (sum + K)");
    for (int i = 0; i < 32; i++) {
        z -= (((y << 4) ^ (y >> 5)) + y) ^ (s + tk[s >> 11 & 3]);
        s -= 0x9e3779b9;
        y -= (((z << 4) ^ (z >> 5)) + z) ^ (s + tk[s & 3]);
        T("round %2d: sum = %08x, z = %08x, y = %08x", i + 1, s, z, y);
    }
    wbe(b, y);
    wbe(b + 4, z);
}

static u32 ie[52], id[52];

static u32 imul(u32 a, u32 b) {
    u64 p = (u64)(a ? a : 65536) * (b ? b : 65536) % 65537;
    return p & 65535;
}

static u32 iinv(u32 a) {
    u32 r = 1;
    for (int i = 0; i < 65535; i++) r = imul(r, a);
    return r;
}

static void idea_init(const u8 *k, int n) {
    (void)n;
    for (int i = 0; i < 52; i++) {
        int bit = (i / 8 * 25 + i % 8 * 16) % 128, v = 0;
        for (int j = 0; j < 16; j++) {
            int q = (bit + j) % 128;
            v = v << 1 | (k[q / 8] >> (7 - q % 8) & 1);
        }
        ie[i] = v;
    }
    for (int r = 0; r < 9; r++) {
        const u32 *e = ie + (8 - r) * 6;
        int x = r && r < 8;
        id[r * 6] = iinv(e[0]);
        id[r * 6 + 1] = -e[x ? 2 : 1] & 65535;
        id[r * 6 + 2] = -e[x ? 1 : 2] & 65535;
        id[r * 6 + 3] = iinv(e[3]);
        if (r < 8) id[r * 6 + 4] = e[-2], id[r * 6 + 5] = e[-1];
    }
}

static void idea(u8 *b, const u32 *k) {
    u32 x[4], t;
    for (int i = 0; i < 4; i++) x[i] = b[i * 2] << 8 | b[i * 2 + 1];
    T("a * b mod 65537, a + b mod 65536, a xor b");
    for (int r = 0; r < 9; r++, k += 6) {
        if (r == 8) t = x[1], x[1] = x[2], x[2] = t;
        x[0] = imul(x[0], k[0]);
        x[1] = (x[1] + k[1]) & 65535;
        x[2] = (x[2] + k[2]) & 65535;
        x[3] = imul(x[3], k[3]);
        if (r < 8) {
            u32 p = imul(x[0] ^ x[2], k[4]);
            u32 q = imul(((x[1] ^ x[3]) + p) & 65535, k[5]);
            p = (p + q) & 65535;
            x[0] ^= q; x[3] ^= p;
            t = x[1] ^ p; x[1] = x[2] ^ q; x[2] = t;
        }
        T("round %d: %04x %04x %04x %04x", r + 1, x[0], x[1], x[2], x[3]);
    }
    for (int i = 0; i < 4; i++) b[i * 2] = x[i] >> 8, b[i * 2 + 1] = x[i];
}
static void idea_enc(u8 *b) { idea(b, ie); }
static void idea_dec(u8 *b) { idea(b, id); }

static u32 rk[44];

static void rc_keys(const u8 *k, int n, int t) {
    u32 l[64] = {0}, a = 0, b = 0;
    int c = (n + 3) / 4;
    for (int i = n - 1; i >= 0; i--) l[i / 4] = (l[i / 4] << 8) + k[i];
    rk[0] = 0xb7e15163;
    for (int i = 1; i < t; i++) rk[i] = rk[i - 1] + 0x9e3779b9;
    for (int s = 0, i = 0, j = 0; s < 3 * (t > c ? t : c); s++) {
        a = rk[i] = rol(rk[i] + a + b, 3);
        b = l[j] = rol(l[j] + a + b, a + b);
        i = (i + 1) % t;
        j = (j + 1) % c;
    }
}
static void rc5_init(const u8 *k, int n) { rc_keys(k, n, 26); }
static void rc6_init(const u8 *k, int n) { rc_keys(k, n, 44); }

static void rc5_enc(u8 *p) {
    u32 a = le32(p) + rk[0], b = le32(p + 4) + rk[1];
    for (int i = 1; i <= 12; i++) {
        a = rol(a ^ b, b) + rk[2 * i];
        b = rol(b ^ a, a) + rk[2 * i + 1];
        T("round %2d: A = %08x, B = %08x", i, a, b);
    }
    wle(p, a);
    wle(p + 4, b);
}

static void rc5_dec(u8 *p) {
    u32 a = le32(p), b = le32(p + 4);
    T("B = ((B - S) >>> A) xor A, A = ((A - S) >>> B) xor B");
    for (int i = 12; i; i--) {
        b = ror(b - rk[2 * i + 1], a) ^ a;
        a = ror(a - rk[2 * i], b) ^ b;
        T("round %2d: B = %08x, A = %08x", 13 - i, b, a);
    }
    wle(p, a - rk[0]);
    wle(p + 4, b - rk[1]);
}

static void rc6_enc(u8 *p) {
    u32 a = le32(p), b = le32(p + 4) + rk[0], c = le32(p + 8), d = le32(p + 12) + rk[1];
    for (int i = 1; i <= 20; i++) {
        u32 t = rol(b * (2 * b + 1), 5), u = rol(d * (2 * d + 1), 5);
        a = rol(a ^ t, u) + rk[2 * i];
        c = rol(c ^ u, t) + rk[2 * i + 1];
        t = a; a = b; b = c; c = d; d = t;
        T("round %2d: %08x %08x %08x %08x", i, a, b, c, d);
    }
    wle(p, a + rk[42]); wle(p + 4, b); wle(p + 8, c + rk[43]); wle(p + 12, d);
}

static void rc6_dec(u8 *p) {
    u32 a = le32(p) - rk[42], b = le32(p + 4), c = le32(p + 8) - rk[43], d = le32(p + 12);
    T("t = B(2B+1) <<< 5, u = D(2D+1) <<< 5, C = ((C - S) >>> t) xor u, A = ((A - S) >>> u) xor t");
    for (int i = 20; i; i--) {
        u32 t = d;
        d = c; c = b; b = a; a = t;
        u32 u = rol(d * (2 * d + 1), 5);
        t = rol(b * (2 * b + 1), 5);
        c = ror(c - rk[2 * i + 1], t) ^ u;
        a = ror(a - rk[2 * i], u) ^ t;
        T("round %2d: %08x %08x %08x %08x", 21 - i, a, b, c, d);
    }
    wle(p, a); wle(p + 4, b - rk[0]); wle(p + 8, c); wle(p + 12, d - rk[1]);
}

static u64 sk[34];
static int sr;
static u64 rol64(u64 x, int n) { return x << n | x >> (64 - n); }
static u64 le64(const u8 *p) { return (u64)le32(p + 4) << 32 | le32(p); }

static void speck_init(const u8 *k, int n) {
    int m = n / 8;
    u64 l[40], a = le64(k);
    sr = 30 + m;
    for (int i = 1; i < m; i++) l[i - 1] = le64(k + i * 8);
    for (int i = 0; i < sr; i++) {
        sk[i] = a;
        l[i + m - 1] = (a + rol64(l[i], 56)) ^ (u64)i;
        a = rol64(a, 3) ^ l[i + m - 1];
    }
}

static void speck(u8 *b, int dec) {
    u64 y = le64(b), x = le64(b + 8);
    if (dec) T("y = (x xor y) >>> 3, x = ((x xor K) - y) <<< 8");
    for (int i = 0; i < sr; i++) {
        if (dec) y = rol64(x ^ y, 61), x = rol64((x ^ sk[sr - 1 - i]) - y, 8);
        else x = (rol64(x, 56) + y) ^ sk[i], y = rol64(y, 3) ^ x;
        T("round %2d: x = %016lx, y = %016lx", i + 1, (unsigned long)x, (unsigned long)y);
    }
    wle(b, y); wle(b + 4, y >> 32); wle(b + 8, x); wle(b + 12, x >> 32);
}
static void speck_enc(u8 *b) { speck(b, 0); }
static void speck_dec(u8 *b) { speck(b, 1); }

static u32 mk[32];

static u32 sm_sub(u32 x) {
    u32 r = 0;
    for (int i = 24; i >= 0; i -= 8) r = r << 8 | sbox[x >> i & 255];
    return r;
}

static u8 sm_affine(u8 x) {
    u8 r = 0;
    for (int i = 0; i < 8; i++) r |= (__builtin_popcount(x & ((0xa7 << i | 0xa7 >> (8 - i)) & 255)) & 1) << i;
    return r ^ 0xd3;
}

static void sm4_init(const u8 *k, int n) {
    static const u32 fk[] = {0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc};
    u32 w[36];
    (void)n;
    for (int i = 0; i < 256; i++) sbox[i] = sm_affine(ginv(sm_affine(i), 0x1f5));
    for (int i = 0; i < 4; i++) w[i] = be32(k + i * 4) ^ fk[i];
    for (int i = 0; i < 32; i++) {
        u32 ck = 0;
        for (int j = 0; j < 4; j++) ck = ck << 8 | ((4 * i + j) * 7 & 255);
        u32 t = sm_sub(w[i + 1] ^ w[i + 2] ^ w[i + 3] ^ ck);
        mk[i] = w[i + 4] = w[i] ^ t ^ rol(t, 13) ^ rol(t, 23);
    }
}

static void sm4(u8 *b, int dec) {
    u32 x[36];
    for (int i = 0; i < 4; i++) x[i] = be32(b + i * 4);
    for (int i = 0; i < 32; i++) {
        u32 t = sm_sub(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ mk[dec ? 31 - i : i]);
        x[i + 4] = x[i] ^ t ^ rol(t, 2) ^ rol(t, 10) ^ rol(t, 18) ^ rol(t, 24);
        T("round %2d: X%d = X%d xor L(S(X%d xor X%d xor X%d xor K%d)) = %08x", i + 1, i + 4, i, i + 1, i + 2, i + 3,
          dec ? 32 - i : i + 1, x[i + 4]);
    }
    for (int i = 0; i < 4; i++) wbe(b + i * 4, x[35 - i]);
}
static void sm4_enc(u8 *b) { sm4(b, 0); }
static void sm4_dec(u8 *b) { sm4(b, 1); }

static u32 gk[8];
static const char *GS[] = {"C462A5B9E8D703F1", "68239A5C1E47BD0F", "B3582FADE174C960", "C821D4F670A53E9B",
                           "7F5A816D093EB42C", "5DF692CAB78143E0", "8E25691CF4B0DA37", "17ED05834FA69CB2"};

static int nib(char c) { return c <= '9' ? c - '0' : c - 'A' + 10; }
static void magma_init(const u8 *k, int n) { for (int i = 0; i < n / 4; i++) gk[i] = be32(k + i * 4); }

static void magma(u8 *b, int dec) {
    u32 l = be32(b), r = be32(b + 4);
    for (int i = 0; i < 32; i++) {
        int j = (dec ? i < 8 : i < 24) ? i % 8 : 7 - i % 8;
        u32 t = r + gk[j], f = 0;
        for (int s = 0; s < 8; s++) f |= (u32)nib(GS[s][t >> 4 * s & 15]) << 4 * s;
        t = l ^ rol(f, 11);
        l = r;
        r = t;
        T("round %2d: R = L xor (S(R + K%d) <<< 11) = %08x", i + 1, j + 1, r);
    }
    wbe(b, r);
    wbe(b + 4, l);
}
static void magma_enc(u8 *b) { magma(b, 0); }
static void magma_dec(u8 *b) { magma(b, 1); }

static u8 q[2][256];
static u32 fk[40], fs[4];
static int fn;

static u32 fh(u32 x, const u32 *l, int k) {
    static const u8 o[5][4] = {{1, 0, 1, 0}, {0, 0, 1, 1}, {0, 1, 0, 1}, {1, 1, 0, 0}, {1, 0, 0, 1}};
    static const u8 m[4][4] = {{1, 0xef, 0x5b, 0x5b}, {0x5b, 0xef, 0xef, 1}, {0xef, 0x5b, 1, 0xef}, {0xef, 1, 0xef, 0x5b}};
    u32 r = 0;
    u8 y[4];
    wle(y, x);
    for (int s = k; s >= 0; s--)
        for (int i = 0; i < 4; i++) y[i] = q[o[s][i]][y[i]] ^ (s ? l[s - 1] >> 8 * i & 255 : 0);
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) r ^= (u32)gmul(y[j], m[i][j], 0x169) << 8 * i;
    return r;
}

static void twofish_init(const u8 *k, int n) {
    static const char *t[2][4] = {{"817D6F320B59ECA4", "ECB81235F4A6709D", "BA5E6D90C8F32471", "D7F4126E9B3085CA"},
                                  {"28BDF76E31940AC5", "1E2B4C376DA5F908", "4C75169A0ED82B3F", "B951C3DE647F208A"}};
    static const u8 rs[4][8] = {{1, 0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e}, {0xa4, 0x56, 0x82, 0xf3, 0x1e, 0xc6, 0x68, 0xe5},
                                {2, 0xa1, 0xfc, 0xc1, 0x47, 0xae, 0x3d, 0x19}, {0xa4, 0x55, 0x87, 0x5a, 0x58, 0xdb, 0x9e, 3}};
    for (int w = 0; w < 2; w++)
        for (int i = 0; i < 256; i++) {
            int a = i >> 4, b = i & 15;
            for (int s = 0; s < 4; s += 2) {
                int c = a ^ b, d = (a ^ (b >> 1 | b << 3) ^ a << 3) & 15;
                a = nib(t[w][s][c]);
                b = nib(t[w][s + 1][d]);
            }
            q[w][i] = b << 4 | a;
        }
    u32 e[4], o[4];
    fn = n / 8;
    for (int i = 0; i < fn; i++) {
        e[i] = le32(k + i * 8);
        o[i] = le32(k + i * 8 + 4);
        u32 v = 0;
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 8; c++) v ^= (u32)gmul(k[i * 8 + c], rs[r][c], 0x14d) << 8 * r;
        fs[fn - 1 - i] = v;
    }
    for (int i = 0; i < 20; i++) {
        u32 a = fh(2 * i * 0x01010101u, e, fn), b = rol(fh((2 * i + 1) * 0x01010101u, o, fn), 8);
        fk[2 * i] = a + b;
        fk[2 * i + 1] = rol(a + 2 * b, 9);
    }
}

static void twofish(u8 *b, int dec) {
    u32 x[4], t;
    for (int i = 0; i < 4; i++) x[i] = le32(b + i * 4) ^ fk[i + (dec ? 4 : 0)];
    T("whitening xor K = %08x %08x %08x %08x", x[0], x[1], x[2], x[3]);
    for (int i = 0; i < 16; i++) {
        int r = dec ? 15 - i : i;
        u32 u = fh(x[0], fs, fn), v = fh(rol(x[1], 8), fs, fn);
        u32 f = u + v + fk[8 + 2 * r], g = u + 2 * v + fk[9 + 2 * r];
        if (dec) x[2] = rol(x[2], 1) ^ f, x[3] = ror(x[3] ^ g, 1);
        else x[2] = ror(x[2] ^ f, 1), x[3] = rol(x[3], 1) ^ g;
        t = x[0]; x[0] = x[2]; x[2] = t;
        t = x[1]; x[1] = x[3]; x[3] = t;
        T("round %2d: g, PHT, + K, xor, rotate = %08x %08x %08x %08x", i + 1, x[0], x[1], x[2], x[3]);
    }
    for (int i = 0; i < 4; i++) wle(b + i * 4, x[(i + 2) % 4] ^ fk[i + (dec ? 0 : 4)]);
}
static void twofish_enc(u8 *b) { twofish(b, 0); }
static void twofish_dec(u8 *b) { twofish(b, 1); }

static const char *SS[] = {"38F1A65BED42709C", "FC27905A1BE86D34", "86793CAFD1E40B52", "0FB8C963D124A75E",
                           "1F83C0B6254A9E7D", "F52B4A9C03E8D671", "72C5846BE91FD3A0", "1DF0E82B74CA9356"};
static u32 zk[33][4];

static void ssub(u32 *x, int s, int dec) {
    u32 y[4] = {0};
    for (int i = 0; i < 32; i++) {
        int v = (x[0] >> i & 1) | (x[1] >> i & 1) << 1 | (x[2] >> i & 1) << 2 | (x[3] >> i & 1) << 3, r = 0;
        if (dec) while (nib(SS[s][r]) != v) r++;
        else r = nib(SS[s][v]);
        for (int j = 0; j < 4; j++) y[j] |= (u32)(r >> j & 1) << i;
    }
    memcpy(x, y, 16);
}

static void serpent_init(const u8 *k, int n) {
    u8 p[33] = {0};
    u32 w[140];
    memcpy(p, k, n);
    p[n] = 1;
    for (int i = 0; i < 8; i++) w[i] = le32(p + i * 4);
    for (int i = 0; i < 132; i++) w[i + 8] = rol(w[i] ^ w[i + 3] ^ w[i + 5] ^ w[i + 7] ^ 0x9e3779b9 ^ i, 11);
    for (int i = 0; i < 33; i++) {
        memcpy(zk[i], w + 8 + i * 4, 16);
        ssub(zk[i], mod(3 - i, 8), 0);
    }
}

static void sxor(u32 *x, int r) { for (int i = 0; i < 4; i++) x[i] ^= zk[r][i]; }

static void serpent_enc(u8 *b) {
    u32 x[4];
    for (int i = 0; i < 4; i++) x[i] = le32(b + i * 4);
    for (int r = 0; r < 32; r++) {
        sxor(x, r);
        ssub(x, r % 8, 0);
        if (r < 31) {
            x[0] = rol(x[0], 13); x[2] = rol(x[2], 3);
            x[1] = rol(x[1] ^ x[0] ^ x[2], 1); x[3] = rol(x[3] ^ x[2] ^ x[0] << 3, 7);
            x[0] = rol(x[0] ^ x[1] ^ x[3], 5); x[2] = rol(x[2] ^ x[3] ^ x[1] << 7, 22);
        } else sxor(x, 32);
        T("round %2d: xor K, S%d, mix = %08x %08x %08x %08x", r + 1, r % 8, x[0], x[1], x[2], x[3]);
    }
    for (int i = 0; i < 4; i++) wle(b + i * 4, x[i]);
}

static void serpent_dec(u8 *b) {
    u32 x[4];
    for (int i = 0; i < 4; i++) x[i] = le32(b + i * 4);
    for (int r = 31; r >= 0; r--) {
        if (r < 31) {
            x[2] = ror(x[2], 22) ^ x[3] ^ x[1] << 7; x[0] = ror(x[0], 5) ^ x[1] ^ x[3];
            x[3] = ror(x[3], 7) ^ x[2] ^ x[0] << 3; x[1] = ror(x[1], 1) ^ x[0] ^ x[2];
            x[2] = ror(x[2], 3); x[0] = ror(x[0], 13);
        } else sxor(x, 32);
        ssub(x, r % 8, 1);
        sxor(x, r);
        T("round %2d: unmix, S%d^-1, xor K%d = %08x %08x %08x %08x", 32 - r, r % 8, r, x[0], x[1], x[2], x[3]);
    }
    for (int i = 0; i < 4; i++) wle(b + i * 4, x[i]);
}

static const Block table[] = {
    {"aes-128", 16, {16}, aes_init, aes_enc, aes_dec},
    {"aes-192", 16, {24}, aes_init, aes_enc, aes_dec},
    {"aes-256", 16, {32}, aes_init, aes_enc, aes_dec},
    {"des", 8, {8}, des_init, des_enc, des_dec},
    {"3des", 8, {24, 16}, des_init, des_enc, des_dec},
    {"blowfish", 8, {0}, bf_init, bf_enc, bf_dec},
    {"twofish", 16, {32, 24, 16}, twofish_init, twofish_enc, twofish_dec},
    {"serpent", 16, {32, 24, 16}, serpent_init, serpent_enc, serpent_dec},
    {"idea", 8, {16}, idea_init, idea_enc, idea_dec},
    {"rc5", 8, {0}, rc5_init, rc5_enc, rc5_dec},
    {"rc6", 16, {32, 24, 16}, rc6_init, rc6_enc, rc6_dec},
    {"tea", 8, {16}, tea_init, tea_enc, tea_dec},
    {"xtea", 8, {16}, tea_init, xtea_enc, xtea_dec},
    {"speck", 16, {32, 24, 16}, speck_init, speck_enc, speck_dec},
    {"sm4", 16, {16}, sm4_init, sm4_enc, sm4_dec},
    {"magma", 8, {32}, magma_init, magma_enc, magma_dec},
    {0}};

static void ghash(u8 *y, const u8 *h, Buf d) {
    for (size_t o = 0; o < d.n; o += 16) {
        u8 z[16] = {0}, v[16];
        for (size_t i = 0; i < 16 && o + i < d.n; i++) y[i] ^= d.p[o + i];
        memcpy(v, h, 16);
        for (int i = 0; i < 128; i++) {
            if (y[i / 8] >> (7 - i % 8) & 1) for (int j = 0; j < 16; j++) z[j] ^= v[j];
            int c = v[15] & 1;
            for (int j = 15; j; j--) v[j] = v[j] >> 1 | v[j - 1] << 7;
            v[0] = v[0] >> 1 ^ (c ? 0xe1 : 0);
        }
        memcpy(y, z, 16);
    }
}

static void step(u8 *c, int size, int low) { for (int i = size - 1; i >= low && !++c[i]; i--); }

static Buf gcm(const Block *b, Buf in, Buf iv) {
    u8 h[16] = {0}, j[16] = {0}, y[16] = {0}, len[16] = {0}, k[16];
    Buf aad = text(opt.aad ? opt.aad : ""), tag;
    if (b->size != 16) die("gcm needs a 16-byte block cipher");
    if (opt.tag) tag = keybytes(opt.tag, "--tag", (int[]){16, 0});
    else {
        if (in.n < 16) die("ciphertext is too short to hold a tag");
        in.n -= 16;
        tag = (Buf){in.p + in.n, 16};
    }
    b->enc(h);
    if (iv.n == 12) memcpy(j, iv.p, 12), j[15] = 1;
    else {
        ghash(j, h, iv);
        wr64(len + 8, iv.n * 8);
        ghash(j, h, (Buf){len, 16});
    }
    ghash(y, h, aad);
    ghash(y, h, in);
    wr64(len, aad.n * 8);
    wr64(len + 8, in.n * 8);
    ghash(y, h, (Buf){len, 16});
    memcpy(k, j, 16);
    b->enc(k);
    for (int i = 0; i < 16; i++) y[i] ^= k[i];
    calc("H = E(0) = %s", hex(h, 16));
    calc("tag = GHASH(H, aad, C) xor E(J0) = %s", hex(y, 16));
    if (!same(y, tag.p, 16)) die("authentication failed: wrong key, IV, tag or modified data");
    Buf o = buf(in.n);
    for (size_t i = 0; i < in.n; i += 16) {
        step(j, 16, 12);
        memcpy(k, j, 16);
        trace = !i;
        T("counter = %s", hex(j, 16));
        b->enc(k);
        trace = 0;
        size_t m = in.n - i < 16 ? in.n - i : 16;
        for (size_t x = 0; x < m; x++) o.p[i + x] = in.p[i + x] ^ k[x];
        calc("P%zu = C%zu xor E(counter) = %s", i / 16 + 1, i / 16 + 1, hex(o.p + i, m));
    }
    return o;
}

static Buf modes(const Block *b, Buf key, const char *mode, Buf iv, Buf in) {
    size_t s = b->size;
    int ecb = !strcmp(mode, "ecb"), cbc = !strcmp(mode, "cbc"), cfb = !strcmp(mode, "cfb");
    int ofb = !strcmp(mode, "ofb"), ctr = !strcmp(mode, "ctr");
    b->init(key.p, key.n);
    calc("%s key = %s, mode = %s", b->name, hex(key.p, key.n), mode);
    if (!strcmp(mode, "gcm")) return gcm(b, in, iv);
    if ((ecb || cbc) && (!in.n || in.n % s)) die("ciphertext length must be a multiple of %zu bytes", s);
    Buf o = buf(in.n);
    u8 v[16] = {0}, t[16];
    if (!ecb) memcpy(v, iv.p, s);
    for (size_t i = 0; i < in.n; i += s) {
        size_t m = in.n - i < s ? in.n - i : s, n = i / s + 1;
        trace = !i;
        if (ecb || cbc) {
            memcpy(t, in.p + i, s);
            T("C1 = %s", hex(t, s));
            b->dec(t);
            for (size_t x = 0; x < s; x++) o.p[i + x] = t[x] ^ v[x];
            if (cbc) memcpy(v, in.p + i, s);
            if (ecb) calc("P%zu = D(C%zu) = %s", n, n, hex(o.p + i, s));
            else if (n == 1) calc("P1 = D(C1) xor IV = %s", hex(o.p, s));
            else calc("P%zu = D(C%zu) xor C%zu = %s", n, n, n - 1, hex(o.p + i, s));
        } else {
            memcpy(t, v, s);
            T("IV = %s", hex(t, s));
            b->enc(t);
            for (size_t x = 0; x < m; x++) o.p[i + x] = in.p[i + x] ^ t[x];
            if (ofb) memcpy(v, t, s);
            if (cfb) memcpy(v, in.p + i, m);
            if (ctr) step(v, s, 0);
            calc("P%zu = C%zu xor E(%s) = %s", n, n, ctr ? "counter" : ofb ? "previous E" : n > 1 ? "previous C" : "IV",
                 hex(o.p + i, m));
        }
        trace = 0;
    }
    return ecb || cbc ? unpad(o, s) : o;
}

Buf aes_cbc(Buf key, const u8 *iv, Buf in) { return modes(table, key, "cbc", (Buf){(u8 *)iv, 16}, in); }

static Buf block(Buf in) {
    const Block *b = table;
    while (strcmp(b->name, cur->name)) b++;
    const char *mode = opt.mode ? opt.mode : "cbc";
    if (!strstr("ecb cbc cfb ofb ctr gcm", mode) || strlen(mode) != 3) die("unknown mode '%s' (ecb, cbc, cfb, ofb, ctr, gcm)", mode);
    Buf key = keybytes(opt.key, "--key", b->keys[0] ? b->keys : NULL), iv = {0};
    if (!b->keys[0] && (key.n < 1 || key.n > (is("blowfish") ? 56 : 255))) die("bad key length: %zu bytes", key.n);
    if (!strcmp(mode, "gcm")) iv = keybytes(opt.iv, "--iv", (int[]){12, 16, 8, 0});
    else if (strcmp(mode, "ecb")) iv = keybytes(opt.iv, "--iv", (int[]){b->size, 0});
    return modes(b, key, mode, iv, decode(in, opt.format));
}

#define B(n, k) {n, "Block ciphers", "--key " k ", --iv unless ecb, [--mode]", block}
const Cipher blocks[] = {
    B("aes-128", "16 bytes"), B("aes-192", "24 bytes"), B("aes-256", "32 bytes"),
    B("des", "8 bytes"), B("3des", "16/24 bytes"), B("blowfish", "1-56 bytes"),
    B("twofish", "16/24/32 bytes"), B("serpent", "16/24/32 bytes"), B("idea", "16 bytes"),
    B("rc5", "1-255 bytes"), B("rc6", "16/24/32 bytes"), B("tea", "16 bytes"),
    B("xtea", "16 bytes"), B("speck", "16/24/32 bytes"), B("sm4", "16 bytes"),
    B("magma", "32 bytes"), {0}};
