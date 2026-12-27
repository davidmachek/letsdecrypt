#ifndef LD_H
#define LD_H
#include <ctype.h>
#include <gmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

typedef struct { u8 *p; size_t n; } Buf;
typedef struct { const char *key, *iv, *mode, *aad, *tag, *format, *hash; int nopad, number; } Options;
typedef struct { const char *name, *group, *key; Buf (*run)(Buf); } Cipher;

extern Options opt;
extern const Cipher *cur;
extern const Cipher encodings[], classics[], blocks[], streams[], publics[];
extern int show, quiet;

void die(const char *f, ...) __attribute__((noreturn, format(printf, 1, 2)));
void calc(const char *f, ...) __attribute__((format(printf, 1, 2)));
void note(const char *f, ...) __attribute__((format(printf, 1, 2)));
void *mem(size_t n);
Buf buf(size_t n);
Buf text(const char *s);
char *hex(const void *p, size_t n);
char *big(mpz_srcptr n);
const char *need(const char *v, const char *flag);
int is(const char *name);
Buf decode(Buf in, const char *format);
Buf keybytes(const char *s, const char *flag, const int *sizes);
int unbase64(Buf in, Buf *out);
int unhex(Buf in, Buf *out);
int printable(Buf b);
Buf unpad(Buf b, int block);
double english(Buf b);
int keynum(mpz_t v, const char *name);
int factor(mpz_t p, mpz_t q, mpz_t n);
void vuln(Buf in);

void sha1(const u8 *p, size_t n, u8 *out);
void sha256(const u8 *p, size_t n, u8 *out);
void hmac256(Buf key, Buf msg, u8 *out);
int same(const u8 *a, const u8 *b, size_t n);
Buf aes_cbc(Buf key, const u8 *iv, Buf in);

static inline u32 rol(u32 x, int n) { n &= 31; return n ? x << n | x >> (32 - n) : x; }
static inline u32 ror(u32 x, int n) { return rol(x, 32 - (n & 31)); }
static inline u32 be32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static inline u32 le32(const u8 *p) { return (u32)p[3] << 24 | p[2] << 16 | p[1] << 8 | p[0]; }
static inline void wbe(u8 *p, u32 x) { p[0] = x >> 24; p[1] = x >> 16; p[2] = x >> 8; p[3] = x; }
static inline void wle(u8 *p, u32 x) { p[3] = x >> 24; p[2] = x >> 16; p[1] = x >> 8; p[0] = x; }
static inline int mod(int a, int m) { return (a % m + m) % m; }
#endif
