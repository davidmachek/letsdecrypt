#include "ld.h"
#include <strings.h>

static const char *ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

static int up(int c) { return toupper(c) - 'A'; }
static int put(int c, int v) { return v + (isupper(c) ? 'A' : 'a'); }

static Buf letters(const char *s, size_t n, const char *abc) {
    Buf o = buf(n);
    o.n = 0;
    for (size_t i = 0; i < n; i++) {
        int c = toupper((u8)s[i]);
        if (c && strchr(abc, c)) o.p[o.n++] = c;
        else if (c == 'J' && strchr(abc, 'I')) o.p[o.n++] = 'I';
    }
    return o;
}

static char *alphabet(const char *key, const char *abc) {
    char *r = mem(strlen(abc)), *w = r;
    Buf k = letters(key, strlen(key), abc);
    for (size_t i = 0; i < k.n; i++) if (!strchr(r, k.p[i])) *w++ = k.p[i];
    for (; *abc; abc++) if (!strchr(r, *abc)) *w++ = *abc;
    return r;
}

static const char *S25 = "ABCDEFGHIKLMNOPQRSTUVWXYZ";

static char *square(const char *key, const char *abc) {
    char *s = alphabet(key, abc);
    int w = strlen(abc) == 36 ? 6 : 5;
    for (int i = 0; i < w; i++) calc("square row %d: %.*s", i + 1, w, s + i * w);
    return s;
}

static int at(const char *s, int c) { return strchr(s, c) - s; }

static char *part(int i, int must) {
    char *s = strdup(need(opt.key, "--key"));
    for (; i; i--) {
        s = strchr(s, ',');
        if (!s) { if (must) die("%s needs --key %s", cur->name, cur->key); return NULL; }
        s++;
    }
    s[strcspn(s, ",")] = 0;
    return s;
}

static int number(const char *s) {
    char *e;
    long v = strtol(s, &e, 10);
    if (e == s || *e || labs(v) > 1000000) die("'%s' is not a valid number", s);
    return v;
}

static Buf affine(Buf in) {
    int a = 1, b = 0, m = 26;
    Buf o = buf(in.n);
    if (is("atbash")) a = b = 25;
    else if (is("rot13")) b = 13;
    else if (opt.key && is("caesar")) b = mod(number(opt.key), 26);
    else if (opt.key) a = mod(number(part(0, 1)), 26), b = mod(number(part(1, 1)), 26);
    else {
        double best = -1e300;
        int ba = 1, bb = 0;
        for (a = 1; a < (is("caesar") ? 2 : 26); a++)
            for (b = 0; b < 26; b++) {
                if (a % 2 == 0 || a == 13) continue;
                int iv = 1;
                while (a * iv % m != 1) iv++;
                for (size_t i = 0; i < in.n; i++)
                    o.p[i] = isalpha(in.p[i]) ? put(in.p[i], mod(iv * (up(in.p[i]) - b), m)) : in.p[i];
                double s = english(o);
                calc("try a=%d b=%d: %.40s (score %.1f)", a, b, o.p, s);
                if (s > best) best = s, ba = a, bb = b;
            }
        a = ba;
        b = bb;
        if (is("caesar")) note("best key: %d", b);
        else note("best key: %d,%d", a, b);
    }
    int iv = 1;
    while (iv < 26 && a * iv % m != 1) iv++;
    if (iv == 26) die("a = %d has no inverse mod 26", a);
    if (a != 1) calc("a^-1 = %d^-1 mod 26 = %d", a, iv);
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i], x = up(c);
        o.p[i] = c;
        if (!isalpha(c)) continue;
        o.p[i] = put(c, mod(iv * (x - b), m));
        if (a == 1) calc("%c: %d - %d = %d mod 26 -> %c", c, x, b, up(o.p[i]), o.p[i]);
        else calc("%c: %d * (%d - %d) = %d mod 26 -> %c", c, iv, x, b, up(o.p[i]), o.p[i]);
    }
    return o;
}

static Buf rot47(Buf in) {
    Buf o = buf(in.n);
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i];
        o.p[i] = c > 32 && c < 127 ? 33 + (c - 33 + 47) % 94 : c;
        if (o.p[i] != c) calc("%c: (%d - 33 + 47) mod 94 + 33 = %d -> %c", c, c, o.p[i], o.p[i]);
    }
    return o;
}

static Buf poly(Buf in) {
    Buf o = buf(in.n), k = {0};
    size_t j = 0;
    int digits = is("gronsfeld"), tri = is("trithemius"), keyed = is("autokey");
    if (!tri) {
        need(opt.key, "--key");
        k = letters(opt.key, strlen(opt.key), digits ? "0123456789" : ABC);
        if (!k.n) die("%s needs --key %s", cur->name, cur->key);
    }
    Buf s = buf(k.n + in.n);
    memcpy(s.p, k.p ? k.p : (u8 *)"", k.n);
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i], x = up(c), p;
        o.p[i] = c;
        if (!isalpha(c)) continue;
        int y = tri ? (int)(j % 26) : digits ? s.p[j % k.n] - '0' : s.p[keyed ? j : j % k.n] - 'A';
        if (is("beaufort")) p = mod(y - x, 26), calc("%c: %d - %d = %d mod 26 -> %c", c, y, x, p, put(c, p));
        else if (is("variant-beaufort")) p = (x + y) % 26, calc("%c: %d + %d = %d mod 26 -> %c", c, x, y, p, put(c, p));
        else if (is("porta")) {
            p = x < 13 ? (x + y / 2) % 13 + 13 : mod(x - 13 - y / 2, 13);
            if (x < 13) calc("%c: (%d + %d) mod 13 + 13 = %d -> %c", c, x, y / 2, p, put(c, p));
            else calc("%c: (%d - 13 - %d) mod 13 = %d -> %c", c, x, y / 2, p, put(c, p));
        } else p = mod(x - y, 26), calc("%c: %d - %d = %d mod 26 -> %c", c, x, y, p, put(c, p));
        o.p[i] = put(c, p);
        if (keyed) s.p[k.n + j] = p + 'A';
        j++;
    }
    return o;
}

static Buf substitution(Buf in) {
    need(opt.key, "--key");
    char *s = alphabet(opt.key, ABC);
    if (is("substitution") && (strlen(opt.key) != 26 || strncasecmp(s, opt.key, 26))) die("--key must be all 26 letters, each once");
    Buf o = buf(in.n);
    calc("cipher: %s", s);
    calc("plain:  %s", ABC);
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i];
        o.p[i] = isalpha(c) ? put(c, at(s, toupper(c))) : c;
        if (isalpha(c)) calc("%c is at position %d -> %c", c, up(o.p[i]), o.p[i]);
    }
    return o;
}

static Buf pairs(Buf in, const char *abc) {
    Buf c = letters((char *)in.p, in.n, abc);
    if (!c.n || c.n % 2) die("%s needs an even number of letters", cur->name);
    return c;
}

static Buf playfair(Buf in) {
    char *s = square(need(opt.key, "--key"), S25);
    Buf o = pairs(in, S25);
    for (size_t i = 0; i < o.n; i += 2) {
        int a = at(s, o.p[i]), b = at(s, o.p[i + 1]), x = o.p[i], y = o.p[i + 1];
        int r = a / 5, c = a % 5, u = b / 5, v = b % 5;
        const char *why = "rectangle, swap columns";
        if (r == u) c = (c + 4) % 5, v = (v + 4) % 5, why = "same row, move left";
        else if (c == v) r = (r + 4) % 5, u = (u + 4) % 5, why = "same column, move up";
        else { int t = c; c = v; v = t; }
        o.p[i] = s[r * 5 + c];
        o.p[i + 1] = s[u * 5 + v];
        calc("%c%c: %s -> %c%c", x, y, why, o.p[i], o.p[i + 1]);
    }
    return o;
}

static Buf foursquare(Buf in) {
    char *s = square(part(0, 1), S25), *t = square(part(1, 1), S25);
    Buf o = pairs(in, S25);
    for (size_t i = 0; i < o.n; i += 2) {
        int a = at(s, o.p[i]), b = at(t, o.p[i + 1]), x = o.p[i], y = o.p[i + 1];
        o.p[i] = S25[a / 5 * 5 + b % 5];
        o.p[i + 1] = S25[b / 5 * 5 + a % 5];
        calc("%c%c: (%d,%d) (%d,%d) -> %c%c", x, y, a / 5 + 1, a % 5 + 1, b / 5 + 1, b % 5 + 1, o.p[i], o.p[i + 1]);
    }
    return o;
}

static Buf bifid(Buf in) {
    char *s = square(part(0, 1), S25), *q = part(1, 0);
    Buf c = letters((char *)in.p, in.n, S25), o = buf(c.n);
    size_t per = q ? number(q) : 0;
    if (!per) per = c.n;
    for (size_t i = 0; i < c.n; i += per) {
        size_t n = c.n - i < per ? c.n - i : per;
        u8 *d = mem(n * 2);
        for (size_t j = 0; j < n; j++) d[j * 2] = at(s, c.p[i + j]) / 5, d[j * 2 + 1] = at(s, c.p[i + j]) % 5;
        for (size_t j = 0; j < n; j++) {
            o.p[i + j] = s[d[j] * 5 + d[j + n]];
            calc("row %d, column %d -> %c", d[j] + 1, d[j + n] + 1, o.p[i + j]);
        }
    }
    return o;
}

static int *numbers(Buf in, size_t *n) {
    int *v = mem((in.n + 1) * sizeof *v), run = 0;
    *n = 0;
    for (size_t i = 0; i < in.n; i++) {
        if (isdigit(in.p[i])) {
            if (!run) (*n)++;
            run = 1;
            v[*n - 1] = (v[*n - 1] * 10 + in.p[i] - '0') % 100000;
        } else run = 0;
    }
    if (!*n) die("%s expects numbers", cur->name);
    return v;
}

static Buf polybius(Buf in) {
    char *s = square(opt.key ? opt.key : "", S25);
    Buf d = letters((char *)in.p, in.n, "12345"), o = buf(d.n / 2);
    if (!d.n || d.n % 2) die("polybius expects pairs of digits 1-5");
    for (size_t i = 0; i < o.n; i++) {
        int r = d.p[i * 2] - '1', c = d.p[i * 2 + 1] - '1';
        o.p[i] = s[r * 5 + c];
        calc("row %d, column %d -> %c", r + 1, c + 1, o.p[i]);
    }
    return o;
}

static Buf tap(Buf in) {
    static const char *abc = "ABCDEFGHIJLMNOPQRSTUVWXYZ";
    Buf o = buf(in.n);
    int n = 0, r = 0, k = 0;
    o.n = 0;
    for (size_t i = 0; i <= in.n; i++) {
        if (i < in.n && in.p[i] == '.') { n++; continue; }
        if (!n) continue;
        if (n > 5) die("tap groups have 1-5 dots");
        if (k++ % 2 == 0) r = n;
        else {
            o.p[o.n++] = abc[(r - 1) * 5 + n - 1];
            calc("%d taps, %d taps -> %c", r, n, o.p[o.n - 1]);
        }
        n = 0;
    }
    if (!k || k % 2) die("tap expects pairs of dot groups");
    return o;
}

static Buf nihilist(Buf in) {
    char *s = square(part(0, 1), S25), *w = part(1, 1);
    Buf k = letters(w, strlen(w), S25);
    size_t n;
    int *v = numbers(in, &n);
    Buf o = buf(n);
    if (!k.n) die("nihilist needs --key %s", cur->key);
    for (size_t i = 0; i < n; i++) {
        int p = at(s, k.p[i % k.n]), y = (p / 5 + 1) * 10 + p % 5 + 1, d = v[i] - y;
        if (d < 11 || d > 55 || d % 10 < 1 || d % 10 > 5) die("%d - %d = %d is not in the square: wrong key", v[i], y, d);
        o.p[i] = s[(d / 10 - 1) * 5 + d % 10 - 1];
        calc("%d - %d = %d -> %c", v[i], y, d, o.p[i]);
    }
    return o;
}

static Buf columns(Buf in, const char *key, int natural) {
    size_t w = natural ? (size_t)natural : strlen(key), pos = 0;
    Buf o = buf(in.n);
    if (w < 1) die("%s needs --key %s", cur->name, cur->key);
    u8 *done = mem(w);
    for (size_t r = 0; r < w; r++) {
        size_t b = w;
        if (natural) b = r;
        else for (size_t i = 0; i < w; i++)
            if (!done[i] && (b == w || toupper(key[i]) < toupper(key[b]))) b = i;
        done[b] = 1;
        size_t len = in.n / w + (b < in.n % w);
        calc("column %zu gets %zu letters: %.*s", b + 1, len, (int)len, in.p + pos);
        for (size_t i = 0; i < len; i++) o.p[i * w + b] = in.p[pos++];
    }
    calc("read rows of %zu: %.60s", w, o.p);
    return o;
}

static Buf columnar(Buf in) { return columns(in, need(opt.key, "--key"), 0); }
static Buf double_columnar(Buf in) { return columns(columns(in, part(1, 1), 0), part(0, 1), 0); }

static Buf scytale(Buf in) {
    int w = number(need(opt.key, "--key"));
    if (w < 1) die("--key must be positive");
    return columns(in, NULL, w);
}

static Buf railfence(Buf in) {
    int r = number(need(opt.key, "--key"));
    if (r < 1) die("--key must be positive");
    size_t p = r > 1 ? 2 * ((size_t)r - 1) : 1, pos = 0;
    Buf o = buf(in.n);
    calc("zigzag period = 2 * (%d - 1) = %zu", r, p);
    for (int k = 0; k < r; k++) {
        size_t from = pos;
        for (size_t i = 0; i < in.n; i++)
            if (i % p == (size_t)k || (k && i % p == p - k)) o.p[i] = in.p[pos++];
        if (from < in.n) calc("rail %d: %.*s", k + 1, (int)(pos - from), in.p + from);
    }
    return o;
}

static Buf adfgvx(Buf in) {
    int six = is("adfgvx"), w = six ? 6 : 5;
    const char *hd = six ? "ADFGVX" : "ADFGX";
    char *s = square(part(0, 1), six ? "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" : S25);
    Buf c = pairs(in, hd), t = columns(c, part(1, 1), 0), o = buf(c.n / 2);
    for (size_t i = 0; i < o.n; i++) {
        int a = at(hd, t.p[i * 2]), b = at(hd, t.p[i * 2 + 1]);
        o.p[i] = s[a * w + b];
        calc("%c%c: row %d, column %d -> %c", t.p[i * 2], t.p[i * 2 + 1], a + 1, b + 1, o.p[i]);
    }
    return o;
}

static Buf hill(Buf in) {
    need(opt.key, "--key");
    Buf k = letters(opt.key, strlen(opt.key), ABC), c = letters((char *)in.p, in.n, ABC), o = buf(c.n);
    int n = k.n == 4 ? 2 : k.n == 9 ? 3 : 0, m[3][3], v[3][3], d, iv = 1;
    if (!n) die("hill needs --key %s", cur->key);
    if (!c.n || c.n % n) die("hill needs a multiple of %d letters", n);
    for (int i = 0; i < n * n; i++) m[i / n][i % n] = k.p[i] - 'A';
    if (n == 2) {
        d = m[0][0] * m[1][1] - m[0][1] * m[1][0];
        v[0][0] = m[1][1]; v[1][1] = m[0][0]; v[0][1] = -m[0][1]; v[1][0] = -m[1][0];
    } else {
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < 3; j++)
                v[j][i] = m[(i + 1) % 3][(j + 1) % 3] * m[(i + 2) % 3][(j + 2) % 3] -
                          m[(i + 1) % 3][(j + 2) % 3] * m[(i + 2) % 3][(j + 1) % 3];
        d = m[0][0] * v[0][0] + m[0][1] * v[1][0] + m[0][2] * v[2][0];
    }
    d = mod(d, 26);
    while (iv < 26 && d * iv % 26 != 1) iv++;
    if (iv == 26) die("key matrix has no inverse mod 26 (det = %d)", d);
    calc("det = %d mod 26, det^-1 = %d", d, iv);
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) v[i][j] = mod(iv * mod(v[i][j], 26), 26);
        if (n == 2) calc("K^-1 row %d: %d %d", i + 1, v[i][0], v[i][1]);
        else calc("K^-1 row %d: %d %d %d", i + 1, v[i][0], v[i][1], v[i][2]);
    }
    for (size_t b = 0; b < c.n; b += n)
        for (int i = 0; i < n; i++) {
            char line[80] = "";
            int s = 0;
            for (int j = 0; j < n; j++) {
                int x = c.p[b + j] - 'A';
                s += v[i][j] * x;
                sprintf(line + strlen(line), "%s%d*%d", j ? " + " : "", v[i][j], x);
            }
            o.p[b + i] = s % 26 + 'A';
            calc("%s = %d mod 26 -> %c", line, s % 26, o.p[b + i]);
        }
    return o;
}

static Buf bacon(Buf in) {
    Buf c = letters((char *)in.p, in.n, "AB"), o = buf(c.n / 5);
    if (!c.n || c.n % 5) die("bacon needs groups of 5 letters A/B");
    for (size_t i = 0; i < o.n; i++) {
        int v = 0;
        for (int j = 0; j < 5; j++) v = v * 2 + c.p[i * 5 + j] - 'A';
        if (v > 25) die("%.5s is not a letter", c.p + i * 5);
        o.p[i] = v + 'A';
        calc("%.5s = %d -> %c", c.p + i * 5, v, o.p[i]);
    }
    return o;
}

static Buf morse(Buf in) {
    static const char *m[] = {".-", "-...", "-.-.", "-..", ".", "..-.", "--.", "....", "..", ".---", "-.-", ".-..", "--",
        "-.", "---", ".--.", "--.-", ".-.", "...", "-", "..-", "...-", ".--", "-..-", "-.--", "--..", "-----", ".----",
        "..---", "...--", "....-", ".....", "-....", "--...", "---..", "----.", ".-.-.-", "--..--", "..--..", "-..-.", "-....-"};
    static const char *abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?/-";
    Buf o = buf(in.n * 2);
    o.n = 0;
    for (size_t i = 0; i < in.n;) {
        size_t n = 0, k;
        while (i + n < in.n && (in.p[i + n] == '.' || in.p[i + n] == '-')) n++;
        if (!n) {
            if (in.p[i] == '/') o.p[o.n++] = ' ';
            else if (!isspace(in.p[i])) die("'%c' is not morse", in.p[i]);
            i++;
            continue;
        }
        for (k = 0; k < 41 && (strlen(m[k]) != n || memcmp(m[k], in.p + i, n)); k++);
        if (k == 41) die("unknown morse code %.*s", (int)n, in.p + i);
        o.p[o.n++] = abc[k];
        calc("%s -> %c", m[k], abc[k]);
        i += n;
    }
    return o;
}

static Buf a1z26(Buf in) {
    size_t n;
    int *v = numbers(in, &n);
    Buf o = buf(n);
    for (size_t i = 0; i < n; i++) {
        if (v[i] < 1 || v[i] > 26) die("%d is not between 1 and 26", v[i]);
        o.p[i] = v[i] + 'A' - 1;
        calc("%d -> %c", v[i], o.p[i]);
    }
    return o;
}

static Buf chaocipher(Buf in) {
    char l[27], r[27], t[27];
    char *u = part(0, 1), *v = part(1, 1);
    Buf a = letters(u, strlen(u), ABC), b = letters(v, strlen(v), ABC), o = letters((char *)in.p, in.n, ABC);
    if (a.n != 26 || b.n != 26 || strspn(ABC, (char *)a.p) != 26 || strspn(ABC, (char *)b.p) != 26)
        die("chaocipher needs --key %s", cur->key);
    strcpy(l, (char *)a.p);
    strcpy(r, (char *)b.p);
    for (size_t i = 0; i < o.n; i++) {
        int k = at(l, o.p[i]), c = o.p[i];
        o.p[i] = r[k];
        calc("%c is at position %d on the left disk -> %c on the right", c, k + 1, r[k]);
        for (int j = 0; j < 26; j++) t[j] = l[(k + j) % 26];
        memcpy(l, t, 1); memcpy(l + 1, t + 2, 12); l[13] = t[1]; memcpy(l + 14, t + 14, 12);
        for (int j = 0; j < 26; j++) t[j] = r[(k + 1 + j) % 26];
        memcpy(r, t, 2); memcpy(r + 2, t + 3, 11); r[13] = t[2]; memcpy(r + 14, t + 14, 12);
    }
    return o;
}

static Buf enigma(Buf in) {
    static const char *names[] = {"I", "II", "III", "IV", "V"}, *notch = "QEVJZ";
    static const char *wire[] = {"EKMFLGDQVZNTOWYHXUSPAIBRCJ", "AJDKSIRUXBLHWTMCQGZNPYFVOE", "BDFHJLCPRTXVZNYEIWGAKMUSQO",
                                 "ESOVPZJAYQUIRHXLNFTGKDCMWB", "VZBRGITYUPSDNHLXAWMJQOFECK"};
    static const char *ukw = "YRUHQSLDPXNGOKMIEBFZCWVJAT";
    int rot[3], plug[26];
    char *s = part(0, 1), *ring = part(1, 1), *pos = part(2, 1), *pl = part(3, 0), *q = strtok(s, " ");
    for (int i = 0; i < 3; i++, q = strtok(NULL, " ")) {
        rot[i] = -1;
        for (int j = 0; q && j < 5; j++) if (!strcasecmp(q, names[j])) rot[i] = j;
        if (rot[i] < 0) die("enigma needs --key %s", cur->key);
    }
    Buf g = letters(ring, strlen(ring), ABC), p = letters(pos, strlen(pos), ABC);
    if (g.n != 3 || p.n != 3) die("enigma needs --key %s", cur->key);
    for (int i = 0; i < 26; i++) plug[i] = i;
    if (pl) {
        Buf z = letters(pl, strlen(pl), ABC);
        if (z.n % 2) die("plugboard needs letter pairs");
        for (size_t i = 0; i < z.n; i += 2) {
            int a = z.p[i] - 'A', b = z.p[i + 1] - 'A';
            if (a == b || plug[a] != a || plug[b] != b) die("plugboard uses a letter twice");
            plug[a] = b;
            plug[b] = a;
        }
    }
    Buf o = buf(in.n);
    for (size_t i = 0; i < in.n; i++) {
        int c = in.p[i], x;
        char path[64];
        o.p[i] = c;
        if (!isalpha(c)) continue;
        int mid = p.p[1] == notch[rot[1]], right = p.p[2] == notch[rot[2]];
        if (mid) p.p[0] = (p.p[0] - 'A' + 1) % 26 + 'A';
        if (mid || right) p.p[1] = (p.p[1] - 'A' + 1) % 26 + 'A';
        p.p[2] = (p.p[2] - 'A' + 1) % 26 + 'A';
        x = plug[up(c)];
        int n = sprintf(path, "%c > %c", toupper(c), x + 'A');
        for (int j = 2; j >= 0; j--) {
            int f = p.p[j] - g.p[j];
            x = mod(wire[rot[j]][mod(x + f, 26)] - 'A' - f, 26);
            n += sprintf(path + n, " > %c", x + 'A');
        }
        x = ukw[x] - 'A';
        n += sprintf(path + n, " > %c", x + 'A');
        for (int j = 0; j < 3; j++) {
            int f = p.p[j] - g.p[j];
            x = mod(at(wire[rot[j]], mod(x + f, 26) + 'A') - f, 26);
            n += sprintf(path + n, " > %c", x + 'A');
        }
        x = plug[x];
        sprintf(path + n, " > %c", x + 'A');
        calc("rotors %.3s: %s", p.p, path);
        o.p[i] = put(c, x);
    }
    return o;
}

#define C(n, k, f) {n, "Classical ciphers", k, f}
const Cipher classics[] = {
    C("caesar", "[--key shift], cracks without it", affine),
    C("rot13", "", affine),
    C("rot47", "", rot47),
    C("atbash", "", affine),
    C("affine", "[--key a,b], cracks without it", affine),
    C("substitution", "--key 26 letters", substitution),
    C("keyword", "--key word", substitution),
    C("vigenere", "--key word", poly),
    C("beaufort", "--key word", poly),
    C("variant-beaufort", "--key word", poly),
    C("gronsfeld", "--key digits", poly),
    C("autokey", "--key word", poly),
    C("porta", "--key word", poly),
    C("trithemius", "", poly),
    C("playfair", "--key word", playfair),
    C("four-square", "--key word1,word2", foursquare),
    C("hill", "--key 4 or 9 letters", hill),
    C("polybius", "[--key word]", polybius),
    C("bifid", "--key word[,period]", bifid),
    C("nihilist", "--key square,word", nihilist),
    C("adfgx", "--key square,word", adfgvx),
    C("adfgvx", "--key square,word", adfgvx),
    C("columnar", "--key word", columnar),
    C("double-columnar", "--key word1,word2", double_columnar),
    C("rail-fence", "--key rails", railfence),
    C("scytale", "--key columns", scytale),
    C("enigma", "--key \"I II III,rings,positions[,plugs]\", e.g. \"I II III,AAA,AAA,AB CD\"", enigma),
    C("chaocipher", "--key left26,right26", chaocipher),
    C("bacon", "", bacon),
    C("morse", "", morse),
    C("tap", "", tap),
    C("a1z26", "", a1z26),
    {0}};
