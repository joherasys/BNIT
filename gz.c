/* A gzip reader (RFC 1951 and 1952). */
#include "gz.h"
#include <stdlib.h>
#include <string.h>

#define WIN 32768u
#define OUT 262144u
#define BITS 15

enum { S_MEMBER, S_BLOCK, S_STORED, S_CODES, S_TRAILER, S_DONE };

struct Gz {
    GzRead rd; void *ctx;
    uint8_t in[65536]; uint32_t ip, in_n;
    uint64_t bb; uint32_t bc;                   /* bits waiting, and how many */
    int state, err, first, final;
    uint32_t left;                              /* stored bytes still to copy */
    uint16_t lt[1 << BITS], dt[1 << BITS];      /* symbol << 4 | code length; 0 is not a code */
    uint8_t buf[WIN + OUT + 258]; uint32_t rp, pos;
    uint64_t made; uint32_t crc;                /* of this member */
    uint32_t ct[8][256];
};

Gz *gz_new(GzRead rd, void *ctx)
{
    Gz *z = calloc(1, sizeof *z);
    if (!z) return NULL;
    z->rd = rd; z->ctx = ctx; z->first = 1;
    for (uint32_t i = 0; i < 256; i++) { uint32_t c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320u ^ c >> 1 : c >> 1; z->ct[0][i] = c; }
    for (int t = 1; t < 8; t++) for (int i = 0; i < 256; i++) z->ct[t][i] = z->ct[t - 1][i] >> 8 ^ z->ct[0][z->ct[t - 1][i] & 255];
    return z;
}

static void crc_add(Gz *z, const uint8_t *p, size_t n)
{
    uint32_t c = ~z->crc;
    for (; n >= 8; n -= 8, p += 8) {
        uint32_t a, b; memcpy(&a, p, 4); memcpy(&b, p + 4, 4); a ^= c;
        c = z->ct[7][a & 255] ^ z->ct[6][a >> 8 & 255] ^ z->ct[5][a >> 16 & 255] ^ z->ct[4][a >> 24]
          ^ z->ct[3][b & 255] ^ z->ct[2][b >> 8 & 255] ^ z->ct[1][b >> 16 & 255] ^ z->ct[0][b >> 24];
    }
    while (n--) c = c >> 8 ^ z->ct[0][(c ^ *p++) & 255];
    z->crc = ~c;
}

static int more_in(Gz *z)
{
    if (z->ip < z->in_n) return 1;
    int n = z->rd(z->ctx, z->in, sizeof z->in);
    if (n < 0) z->err = -2;
    z->ip = 0; z->in_n = n > 0 ? (uint32_t)n : 0;
    return n > 0;
}

/* Makes at least n (up to 48) bits ready. The 8 bytes after the last code mean that asking for 48 never runs out in a good file. */
static int need(Gz *z, uint32_t n)
{
    if (z->bc >= n) return 1;
    if (z->in_n - z->ip >= 8) {
        uint64_t v; memcpy(&v, z->in + z->ip, 8);
        z->bb |= v << z->bc; z->ip += (63 - z->bc) >> 3; z->bc |= 56;
        return 1;
    }
    while (z->bc < n) {
        if (!more_in(z)) { if (!z->err) z->err = -1; return 0; }
        z->bb |= (uint64_t)z->in[z->ip++] << z->bc; z->bc += 8;
    }
    return 1;
}
static uint32_t bits(Gz *z, uint32_t n)
{
    if (!n || !need(z, n)) return 0;
    uint32_t v = (uint32_t)(z->bb & ((1ull << n) - 1));
    z->bb >>= n; z->bc -= n;
    return v;
}

static int table(uint16_t *t, const uint8_t *len, int n)
{
    uint32_t count[BITS + 1] = { 0 }, next[BITS + 2] = { 0 }, code = 0, used = 0;
    for (int i = 0; i < n; i++) count[len[i]]++;
    count[0] = 0;
    for (int l = 1; l <= BITS; l++) { code = (code + count[l - 1]) << 1; next[l] = code; used += count[l] << (BITS - l); }
    if (used > 1u << BITS) return 0;
    memset(t, 0, sizeof(uint16_t) << BITS);
    for (int i = 0; i < n; i++) {
        uint32_t l = len[i], c, r = 0;
        if (!l) continue;
        c = next[l]++;
        for (uint32_t k = 0; k < l; k++) r |= (c >> k & 1) << (l - 1 - k);
        for (; r < 1u << BITS; r += 1u << l) t[r] = (uint16_t)(i << 4 | l);
    }
    return 1;
}

static int symbol(Gz *z, const uint16_t *t)
{
    uint32_t e = t[z->bb & ((1u << BITS) - 1)];
    if (!e) { z->err = -1; return 0; }
    z->bb >>= e & 15; z->bc -= e & 15;
    return (int)(e >> 4);
}

static int block(Gz *z)
{
    uint8_t len[320] = { 0 };
    z->final = (int)bits(z, 1);
    uint32_t type = bits(z, 2);
    if (z->err) return 0;
    if (type == 0) {
        bits(z, z->bc & 7);
        uint32_t a = bits(z, 16), b = bits(z, 16);
        if (z->err || a != (b ^ 0xFFFF)) return 0;
        z->left = a; z->state = S_STORED;
        return 1;
    }
    if (type == 3) return 0;
    z->state = S_CODES;
    if (type == 1) {
        for (int i = 0; i < 288; i++) len[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
        if (!table(z->lt, len, 288)) return 0;
        memset(len, 5, 30);
        return table(z->dt, len, 30);
    }
    static const uint8_t ord[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    int nl = (int)bits(z, 5) + 257, nd = (int)bits(z, 5) + 1, nc = (int)bits(z, 4) + 4, i = 0;
    if (nl > 286 || nd > 30) return 0;
    for (int k = 0; k < nc; k++) len[ord[k]] = (uint8_t)bits(z, 3);
    if (z->err || !table(z->lt, len, 19)) return 0;
    memset(len, 0, sizeof len);
    while (i < nl + nd) {
        if (!need(z, 22)) return 0;
        int s = symbol(z, z->lt), rep; uint8_t v = 0;
        if (z->err) return 0;
        if (s < 16) { len[i++] = (uint8_t)s; continue; }
        if (s == 16) { if (!i) return 0; v = len[i - 1]; rep = 3 + (int)bits(z, 2); }
        else rep = s == 17 ? 3 + (int)bits(z, 3) : 11 + (int)bits(z, 7);
        if (i + rep > nl + nd) return 0;
        while (rep--) len[i++] = v;
    }
    return len[256] && table(z->lt, len, nl) && table(z->dt, len + nl, nd);
}

static int member(Gz *z)
{
    if (!z->first) {
        /* Another .gz may follow, or empty padding. */
        while (z->bc >= 8 || more_in(z)) {
            if (!need(z, 8)) return 0;
            if (z->bb & 255) break;
            bits(z, 8);
        }
        if (z->err) return 0;
        if (z->bc < 8) { z->state = S_DONE; return 1; }
    }
    z->first = 0;
    if (bits(z, 16) != 0x8B1F || bits(z, 8) != 8) return 0;
    uint32_t f = bits(z, 8);
    bits(z, 24); bits(z, 24);
    if (f & 0xE0) return 0;
    if (f & 4) for (uint32_t n = bits(z, 16); n && !z->err; n--) bits(z, 8);
    for (int k = 8; k <= 16; k *= 2) if (f & (uint32_t)k) while (bits(z, 8) && !z->err) {}
    if (f & 2) bits(z, 16);
    z->made = 0; z->crc = 0; z->state = S_BLOCK;
    return !z->err;
}

static int codes(Gz *z, uint32_t start)
{
    static const uint16_t lb[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
    static const uint8_t le[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
    static const uint16_t db[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
    while (z->pos < WIN + OUT) {
        if (!need(z, 48)) return 0;
        int s = symbol(z, z->lt);
        if (z->err) return 0;
        if (s < 256) { z->buf[z->pos++] = (uint8_t)s; continue; }
        if (s == 256) { z->state = z->final ? S_TRAILER : S_BLOCK; return 1; }
        if ((s -= 257) > 28) return 0;
        uint32_t n = lb[s] + bits(z, le[s]);
        int d = symbol(z, z->dt);
        if (z->err || d > 29) return 0;
        uint32_t dist = db[d] + bits(z, d < 4 ? 0 : (uint32_t)(d / 2 - 1));
        if (dist > z->made + (z->pos - start)) return 0;
        uint8_t *o = z->buf + z->pos; const uint8_t *q = o - dist;
        z->pos += n;
        if (dist >= n) memcpy(o, q, n); else while (n--) *o++ = *q++;
    }
    return 1;
}

/* Makes some more output. Returns 0 only if the data is bad. */
static int fill(Gz *z)
{
    if (z->pos > WIN) { memmove(z->buf, z->buf + z->pos - WIN, WIN); z->pos = WIN; }
    z->rp = z->pos;
    while (z->pos == z->rp && z->state != S_DONE) {
        uint32_t start = z->pos; int ok = 1;
        switch (z->state) {
        case S_MEMBER: ok = member(z); break;
        case S_BLOCK: ok = block(z); break;
        case S_STORED:
            while (z->left && z->pos < WIN + OUT && !z->err) {
                if (z->bc) { z->buf[z->pos] = (uint8_t)bits(z, 8); z->pos++; z->left--; if (z->bc < 8) z->bb = 0; continue; }
                z->bb = 0;
                if (!more_in(z)) { if (!z->err) z->err = -1; break; }
                uint32_t k = z->in_n - z->ip;
                if (k > z->left) k = z->left;
                if (k > WIN + OUT - z->pos) k = WIN + OUT - z->pos;
                memcpy(z->buf + z->pos, z->in + z->ip, k); z->ip += k; z->pos += k; z->left -= k;
            }
            if (!z->left) z->state = z->final ? S_TRAILER : S_BLOCK;
            break;
        case S_CODES: ok = codes(z, start); break;
        case S_TRAILER: {
            bits(z, z->bc & 7);
            uint32_t c = bits(z, 32), n = bits(z, 32);
            ok = !z->err && c == z->crc && n == (uint32_t)z->made;
            z->state = S_MEMBER;
            break; }
        }
        if (!ok || z->err) { if (!z->err) z->err = -1; return 0; }
        crc_add(z, z->buf + start, z->pos - start); z->made += z->pos - start;
    }
    return 1;
}

int gz_read(Gz *z, uint8_t *out, uint32_t cap)
{
    uint32_t n = 0;
    while (n < cap) {
        if (z->rp == z->pos) {
            if (z->err || !fill(z)) return z->err;
            if (z->rp == z->pos) break;
        }
        uint32_t k = z->pos - z->rp; if (k > cap - n) k = cap - n;
        memcpy(out + n, z->buf + z->rp, k); z->rp += k; n += k;
    }
    return (int)n;
}
