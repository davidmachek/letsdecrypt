#include "ld.h"
#include <unistd.h>

#define VERSION "0.3"

static const Cipher *groups[] = {encodings, classics, blocks, streams, publics, NULL};

static void ciphers(FILE *f) {
    for (int g = 0; groups[g]; g++) {
        fprintf(f, "\n%s:\n", groups[g]->group);
        for (const Cipher *c = groups[g]; c->name; c++) fprintf(f, "  --%-18s %s\n", c->name, c->key);
    }
}

static void help(void) {
    puts("Let's Decrypt " VERSION "\n\n"
         "usage: letsdecrypt --CIPHER [options] --go-decrypt TEXT\n\n"
         "Input:\n"
         "  --go-decrypt TEXT       message to decrypt\n"
         "  --go-decrypt-file FILE  file to decrypt (default: stdin)\n"
         "  --format FORMAT         hex, base64 or raw (default: detect)\n\n"
         "Key:\n"
         "  --key KEY               key, prefix with hex:, base64: or raw: to force a format\n"
         "  --key-file FILE         read key from file\n"
         "  --private-key FILE      RSA private key in PEM format\n"
         "  --iv IV, --nonce N      IV or nonce (also --iv-file, --nonce-file)\n"
         "  --mode MODE             ecb, cbc, cfb, ofb, ctr, gcm; rsa: oaep, pkcs1, raw\n"
         "  --hash HASH             OAEP hash: sha1, sha256\n"
         "  --tag TAG               authentication tag (default: last 16 bytes)\n"
         "  --aad TEXT              additional authenticated data\n"
         "  --no-padding            keep block padding\n\n"
         "Output:\n"
         "  --show-calculation      show the math step by step\n"
         "  --number                print public-key results as numbers\n"
         "  --save-decrypt FILE     write result to file\n"
         "  --silence               print only the result\n\n"
         "Other:\n"
         "  --detect                guess the cipher or encoding\n"
         "  --vuln                  analyze the ciphertext for weaknesses\n"
         "  --list, --version, --help");
    ciphers(stdout);
}

static Buf slurp(FILE *f) {
    Buf b = {mem(4096), 0};
    size_t cap = 4096, n;
    while ((n = fread(b.p + b.n, 1, cap - b.n, f))) {
        b.n += n;
        if (b.n == cap && !(b.p = realloc(b.p, (cap *= 2) + 1))) die("out of memory");
    }
    if (ferror(f)) die("cannot read input");
    b.p[b.n] = 0;
    return b;
}

static Buf load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) die("cannot open '%s'", path);
    Buf b = slurp(f);
    fclose(f);
    return b;
}

static Buf chomp(Buf b) {
    if (!printable(b)) return b;
    while (b.n && (b.p[b.n - 1] == '\n' || b.p[b.n - 1] == '\r')) b.p[--b.n] = 0;
    return b;
}

static int only(Buf b, const char *set) { return b.n && strspn((char *)b.p, set) == b.n; }

static void detect(Buf in) {
    Buf o;
    int n = 0;
    char *s = (char *)in.p;
#define HIT(...) (n++, printf(__VA_ARGS__), putchar('\n'))
    if (!printable(in)) HIT("raw binary: any block or stream cipher");
    else {
        if (unbase64(in, &o) && o.n >= 73 && o.p[0] == 128 && (o.n - 57) % 16 == 0) HIT("--fernet");
        if (only(in, "01 \n")) HIT("--binary");
        if (only(in, ".- /\n")) HIT("--morse");
        if (only(in, ". \n")) HIT("--tap");
        if (only(in, "12345 \n")) HIT("--polybius");
        if (only(in, "ABab \n")) HIT("--bacon");
        if (only(in, "ADFGXadfgx \n")) HIT("--adfgx");
        else if (only(in, "ADFGVXadfgvx \n")) HIT("--adfgvx");
        if (only(in, "0123456789 ,-\n")) HIT("--a1z26, --nihilist or a public-key cipher");
        if (strchr(s, '%')) HIT("--url");
        if (unhex(in, &o) && o.n) {
            HIT("--base16 (%zu bytes)", o.n);
            if (o.n % 16 == 0) HIT("block cipher in hex: --aes-128, --aes-192, --aes-256, ...");
            else if (o.n % 8 == 0) HIT("block cipher in hex: --des, --3des, --blowfish, ...");
        } else {
            if (only(in, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=\n") && strpbrk(s, "234567=")) HIT("--base32");
            if (!strchr(s, ' ') && in.n % 4 == 0 && unbase64(in, &o) && o.n) {
                HIT("--base64 (%zu bytes)", o.n);
                if (o.n % 128 == 0) HIT("--rsa with a %zu-bit key", o.n * 8);
                if (o.n % 16 == 0) HIT("block cipher in base64: --aes-128, --aes-192, --aes-256, ...");
                else if (o.n % 8 == 0) HIT("block cipher in base64: --des, --3des, --blowfish, ...");
            }
            size_t a = 0, c[26] = {0};
            for (size_t i = 0; i < in.n; i++) if (isalpha(in.p[i])) a++, c[tolower(in.p[i]) - 'a']++;
            if (a && a < 100 && a * 10 > in.n * 7) HIT("letters: a classical cipher, try --caesar without a key first");
            else if (a && a * 10 > in.n * 7) {
                double ic = 0;
                for (int i = 0; i < 26; i++) ic += (double)c[i] * (c[i] - 1.0) / ((double)a * (a - 1.0));
                HIT("letters, index of coincidence %.3f: %s", ic,
                    ic > .058 ? "--caesar, --affine, --substitution or --columnar" : "--vigenere, --playfair, --enigma or similar");
            }
        }
    }
    if (!n) puts("unknown");
}

int main(int argc, char **argv) {
    const char *msg = NULL, *file = NULL, *save = NULL;
    int guess = 0, weak = 0;
    struct { const char *name; const char **to; int file; } vals[] = {
        {"--go-decrypt", &msg, 0}, {"--go-decrypt-file", &file, 0}, {"--format", &opt.format, 0},
        {"--key", &opt.key, 0}, {"--key-file", &opt.key, 1}, {"--private-key", &opt.key, 1},
        {"--iv", &opt.iv, 0}, {"--iv-file", &opt.iv, 1}, {"--nonce", &opt.iv, 0}, {"--nonce-file", &opt.iv, 1},
        {"--mode", &opt.mode, 0}, {"--hash", &opt.hash, 0}, {"--tag", &opt.tag, 0}, {"--aad", &opt.aad, 0},
        {"--save-decrypt", &save, 0}};
    struct { const char *name; int *to; } flags[] = {
        {"--show-calculation", &show}, {"--verbose", &show}, {"--silence", &quiet},
        {"--number", &opt.number}, {"--no-padding", &opt.nopad}, {"--detect", &guess}, {"--vuln", &weak}};

    if (argc < 2) { help(); return 1; }
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        int hit = 0;
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) { help(); return 0; }
        if (!strcmp(a, "--version")) { puts("Let's Decrypt " VERSION); return 0; }
        if (!strcmp(a, "--list")) { ciphers(stdout); return 0; }
        for (size_t j = 0; !hit && j < sizeof vals / sizeof *vals; j++) {
            if (strcmp(a, vals[j].name)) continue;
            if (++i == argc) die("%s needs a value", a);
            *vals[j].to = argv[i];
            if (vals[j].file) {
                Buf b = chomp(load(argv[i]));
                if (!printable(b)) {
                    char *h = hex(b.p, b.n), *s = mem(strlen(h) + 4);
                    sprintf(s, "hex:%s", h);
                    *vals[j].to = s;
                } else *vals[j].to = (char *)b.p;
            }
            hit = 1;
        }
        for (size_t j = 0; !hit && j < sizeof flags / sizeof *flags; j++)
            if (!strcmp(a, flags[j].name)) *flags[j].to = hit = 1;
        for (int g = 0; !hit && groups[g]; g++)
            for (const Cipher *c = groups[g]; c->name; c++)
                if (!strncmp(a, "--", 2) && !strcmp(a + 2, c->name)) {
                    if (cur) die("choose one cipher, got --%s and --%s", cur->name, c->name);
                    cur = c;
                    hit = 1;
                }
        if (!hit) die("unknown option '%s', see --help", a);
    }
    if (!cur && !guess && !weak) die("choose a cipher, see --list");
    if (msg && file) die("use --go-decrypt or --go-decrypt-file, not both");
    Buf in = msg ? text(msg) : file ? load(file) : slurp(stdin);
    if (!opt.format || strcmp(opt.format, "raw")) in = chomp(in);
    if (!in.n) die("nothing to decrypt");
    if (guess) { detect(in); return 0; }
    if (weak) { vuln(in); return 0; }

    calc("%s", cur->name);
    Buf out = cur->run(in);
    if (save) {
        FILE *f = fopen(save, "wb");
        if (!f || fwrite(out.p, 1, out.n, f) != out.n || fclose(f)) die("cannot write '%s'", save);
        note("saved %zu bytes to %s", out.n, save);
        return 0;
    }
    fwrite(out.p, 1, out.n, stdout);
    if (isatty(1) || printable(out)) putchar('\n');
    return fflush(stdout) ? 1 : 0;
}
