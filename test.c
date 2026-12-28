/* Engine tests: test.exe [names|damage|damage-locked [slice of]|others|archives|big]. "big" packs a 5 GB file and only runs when asked. */
#include "core.h"
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
static const char *OSSL[3] = {
    "53616c7465645f5fe6f7f17148e349221c215a74b46a5482e220553729ecb53a7987e28d6bf68ccbef2ba9294fd2cdf9afce18de61354d0d51149383fe200b71",   /* openssl enc -aes-256-cbc -pbkdf2 */
    "53616c7465645f5f89e8a61975049414c53ce668c55028e4b64361a28445b76abcace339feb50ba224020a96809c8090f7c8bfe53b8e9ac4f45550a0b820f51a",   /* openssl enc -aes-128-cbc -md sha256 */
    "53616c7465645f5f9c78dfd8f083efa63e63e845f8b3c63634cf2d278e0e5e9dc3f6f9f3d48e224232cb892fa76f50f58afeea0b27515005d1f337b1294b4da2" }; /* openssl enc -aes-192-cbc -md md5 */
/* a small .tar.gz, locked with openssl enc -aes-256-cbc -pbkdf2 */
static const char *TGZ =
    "53616c7465645f5ff709a3a3574e320188b8029511eefb3558accb19f0a52b71539d2039d1c6f0236e8a6fd7f694ea5472d12e7af5221aacb0b073e4c4df09b1de49549229762a176de724"
    "274018f6b46fbab9e16fd1e6361a1bd560b8f27dcdccb1a169e783e83b6491d92b7584df8345919fab621f54386ff9c57cbfdf5387fc4fcde8b2b0aaf87a5edf1faa66d02902fb10dd458a"
    "bf47817f56627322c2abc1e95a37cce1f74a1d40aceaea445ac19aa0f1822c42bc9d49f0558b3ff7f1ec9acb6724707f5347682682a921f64822755500fb195eec5af108c4cc97adaedd35"
    "296ee1961a707ff6fdb605e376a177a488281916bb3238e61a1880cc1a02d62eb8e8dc19af7667b37f00ec3012f07d623b11eda2945ef2f945174fce7f55a5c81a10939aa973c03ea20534"
    "46eec5cd70a51c295e46adc74ba608e6a69b22945d3d4ae4845a952d6a269ffc156430eb9528cf3eae6a9c603e12f2b930d57daa13362ff60b5addc0d2c7a4217457a3d7";
static int bad, ran;
#define CK(x) do { ran++; if (!(x)) { bad++; printf("FAIL line %d: %s   [%ls]\n", __LINE__, #x, J.err); } } while (0)
static BnJob J;
static wchar_t T[MAX_PATH];
static const wchar_t *PW = L"correct horse battery";
static wchar_t made[2048];

static wchar_t *P(const wchar_t *rel) { static wchar_t b[8][1024]; static int i; i = (i + 1) % 8; swprintf(b[i], 1024, L"\\\\?\\%ls\\%ls", T, rel); return b[i]; }
static void put(const wchar_t *path, const void *d, size_t n) { FILE *f = _wfopen(path, L"wb"); if (!f) { printf("cannot write %ls\n", path); exit(2); } fwrite(d, 1, n, f); fclose(f); }
static uint8_t *get(const wchar_t *path, size_t *n) { FILE *f = _wfopen(path, L"rb"); *n = 0; if (!f) return NULL; _fseeki64(f, 0, SEEK_END); *n = (size_t)_ftelli64(f); rewind(f); uint8_t *b = malloc(*n + 1); if (fread(b, 1, *n, f) != *n) *n = 0; fclose(f); return b; }
static BOOL same(const wchar_t *a, const wchar_t *b) { size_t x, y; uint8_t *p = get(a, &x), *q = get(b, &y); BOOL r = p && q && x == y && !memcmp(p, q, x); free(p); free(q); return r; }
static BOOL exists(const wchar_t *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static wchar_t *M(const wchar_t *rel) { static wchar_t b[4][2048]; static int i; i = (i + 1) % 4; swprintf(b[i], 2048, L"\\\\?\\%ls%ls%ls", made, *rel ? L"\\" : L"", rel); return b[i]; }
static int count(const wchar_t *pat) { WIN32_FIND_DATAW d; HANDLE h = FindFirstFileW(P(pat), &d); int n = 0; if (h != INVALID_HANDLE_VALUE) { do n++; while (FindNextFileW(h, &d)); FindClose(h); } return n; }
static void cancel_at(void *c, BnPhase ph, uint64_t d, uint64_t t) { (void)d; (void)t; if (ph == *(BnPhase *)c) J.cancel = 1; }
static uint8_t *noise(size_t n) { uint8_t *b = malloc(n + 1); uint32_t x = 12345; for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; b[i] = (uint8_t)x; } return b; }
static BnKind kind(const void *p, size_t n, const wchar_t **ext) { BnInfo i; bn_identify_bytes(p, n, n, &i); if (ext) *ext = i.ext; return i.kind; }

static void roundtrip(void)
{
    static const size_t sz[] = { 0, 1, 1000, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, 3 * (1 << 20), 5000000 };
    CreateDirectoryW(P(L"in"), NULL); CreateDirectoryW(P(L"in\\sub"), NULL); CreateDirectoryW(P(L"in\\empty"), NULL);
    CreateDirectoryW(P(L"in\\sub\\\x4e2d\x6587 caf\xe9"), NULL);
    for (int i = 0; i < 8; i++) { wchar_t n[64]; swprintf(n, 64, L"in\\f%d.dat", i); uint8_t *b = noise(sz[i]); put(P(n), b, sz[i]); free(b); }
    put(P(L"in\\sub\\\x4e2d\x6587 caf\xe9\\\xd83d\xde00 note.txt"), "hi", 2);
    /* a path well past the old 260 character limit */
    wchar_t deep[900] = L"in\\"; for (int i = 0; i < 6; i++) { for (int k = 0; k < 60; k++) wcscat(deep, L"d"); CreateDirectoryW(P(deep), NULL); wcscat(deep, L"\\"); }
    wcscat(deep, L"deep.txt"); put(P(deep), "deep", 4);
    put(P(L"lone.txt"), "alone", 5); CreateDirectoryW(P(L"other"), NULL); put(P(L"other\\lone.txt"), "second", 6);
    FILETIME ft = { 0x12345678, 0x01D00000 }, g; HANDLE h = CreateFileW(P(L"in\\f2.dat"), FILE_WRITE_ATTRIBUTES, 0, NULL, OPEN_EXISTING, 0, NULL); SetFileTime(h, NULL, NULL, &ft); CloseHandle(h);
    for (int locked = 0; locked < 2; locked++) {
        const wchar_t *pw = locked ? PW : NULL; wchar_t *it[3] = { _wcsdup(P(L"in")), _wcsdup(P(L"lone.txt")), _wcsdup(P(L"other\\lone.txt")) };
        wchar_t out[1024]; wcscpy(out, P(locked ? L"locked.bin" : L"plain.bin"));
        CK(bn_pack(&J, it, 3, out, pw, FALSE) == BN_OK); CK(J.files == 12); CK(J.dirs == 10);
        BnInfo in; CK(bn_identify(out, &in, NULL, 0) && in.kind == (locked ? BK_BNIT_LOCKED : BK_BNIT));
        size_t n; uint8_t *b = get(out, &n); int seen = 0; for (size_t i = 0; i + 8 < n; i++) if (!memcmp(b + i, "lone.txt", 8)) seen = 1;
        CK(seen == !locked); free(b);                          /* names are hidden when locked */
        CK(bn_unpack(&J, out, T, pw, made, 2048) == BN_OK); CK(J.files == 12);
        for (int i = 0; i < 8; i++) { wchar_t f[64]; swprintf(f, 64, L"in\\f%d.dat", i); CK(same(P(f), M(f))); }
        CK(same(P(deep), M(deep))); CK(same(P(L"lone.txt"), M(L"lone.txt"))); CK(same(P(L"other\\lone.txt"), M(L"lone (2).txt")));
        CK(same(P(L"in\\sub\\\x4e2d\x6587 caf\xe9\\\xd83d\xde00 note.txt"), M(L"in\\sub\\\x4e2d\x6587 caf\xe9\\\xd83d\xde00 note.txt")));
        CK(exists(M(L"in\\empty")));
        h = CreateFileW(M(L"in\\f2.dat"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); GetFileTime(h, NULL, NULL, &g); CloseHandle(h); CK(!CompareFileTime(&ft, &g));
        wchar_t first[2048]; wcscpy(first, made);
        CK(bn_unpack(&J, out, T, pw, made, 2048) == BN_OK && wcscmp(first, made)); /* second time: a new folder */
        CK(bn_pack(&J, it, 3, out, pw, FALSE) == BN_ERR);      /* never replaces without being told */
    }
    CK(count(L"*.part") == 0);
}

static void refusals(void)
{
    wchar_t *in[1] = { _wcsdup(P(L"in")) }, *one[1] = { P(L"lone.txt") };
    CK(bn_unpack(&J, P(L"locked.bin"), T, L"wrong passphrase", made, 2048) == BN_BADPASS);
    CK(bn_unpack(&J, P(L"locked.bin"), T, NULL, made, 2048) == BN_BADPASS);
    CK(bn_pack(&J, one, 1, P(L"short.bin"), L"short", FALSE) == BN_ERR && !exists(P(L"short.bin")));
    CK(bn_pack(&J, in, 1, P(L"in\\inside.bin"), NULL, FALSE) == BN_ERR && !exists(P(L"in\\inside.bin")));
    CK(bn_pack(&J, one, 1, P(L"lone.txt"), NULL, TRUE) == BN_ERR); size_t n; uint8_t *b = get(P(L"lone.txt"), &n); CK(n == 5 && !memcmp(b, "alone", 5)); free(b);
    HANDLE h = CreateFileW(P(L"lone.txt"), GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CK(bn_pack(&J, one, 1, P(L"busy.bin"), NULL, FALSE) == BN_ERR && !exists(P(L"busy.bin"))); CloseHandle(h);
    put(P(L"rep.bin"), "old", 3); CK(bn_pack(&J, one, 1, P(L"rep.bin"), NULL, TRUE) == BN_OK);
    CK(bn_unpack(&J, P(L"rep.bin"), T, NULL, made, 2048) == BN_OK && same(P(L"lone.txt"), M(L"lone.txt")));
    /* a failed replacement leaves the old .bin alone */
    wchar_t *gone[1] = { P(L"not-there") }; uint8_t *b2; size_t n2; b = get(P(L"rep.bin"), &n);
    CK(bn_pack(&J, gone, 1, P(L"rep.bin"), NULL, TRUE) == BN_ERR); b2 = get(P(L"rep.bin"), &n2); CK(n == n2 && !memcmp(b, b2, n)); free(b); free(b2);
    static const wchar_t *no[] = { L"", L"..", L"a/../b", L"/a", L"a/", L"a//b", L"C:/x", L"a:b", L"a\\b", L"nul", L"a/CON.txt", L"com1", L"LPT9.log", L"x.", L"x ", L"a\tb", L"a?" };
    static const wchar_t *yes[] = { L"a", L"a/b.txt", L"...a", L".gitignore", L"console.txt", L"com10", L"a..b" };
    for (int i = 0; i < (int)_countof(no); i++) CK(!bn_safe_path(no[i]));
    for (int i = 0; i < (int)_countof(yes); i++) CK(bn_safe_path(yes[i]));
}

/* slice/of: share the slow locked checks between several runs */
static void damage(int locked, int slice, int of)
{
    int turn = 0;
    uint8_t *d = noise(2500000); put(P(L"mid.dat"), d, 2500000); free(d);
    wchar_t *it[1] = { _wcsdup(P(L"mid.dat")) };
    {
        const wchar_t *pw = locked ? PW : NULL; size_t n;
        CK(bn_pack(&J, it, 1, P(L"d.bin"), pw, TRUE) == BN_OK);
        uint8_t *b = get(P(L"d.bin"), &n);
        /* flip one bit in many places: header, lengths, data, tags */
        for (size_t at = 0; at < n; at += at < 130 ? 1 : 60013) {
            if (turn++ % of != slice) continue;
            b[at] ^= 4; put(P(L"dx.bin"), b, n); b[at] ^= 4;
            BnResult r = bn_unpack(&J, P(L"dx.bin"), T, pw, made, 2048);
            CK(r != BN_OK && r != BN_CANCEL);
        }
        static const size_t cut[] = { 1, 16, 17, 20, 500000, 1048596 };
        for (int i = 0; i < 6; i++) { if (turn++ % of != slice) continue; put(P(L"dx.bin"), b, n - cut[i]); CK(bn_unpack(&J, P(L"dx.bin"), T, pw, made, 2048) == BN_DAMAGED); }
        for (size_t k = 0; k < 110; k += 7) { if (turn++ % of != slice) continue; put(P(L"dx.bin"), b, k); CK(bn_unpack(&J, P(L"dx.bin"), T, pw, made, 2048) != BN_OK); }
        uint8_t *x = malloc(n + 1); memcpy(x, b, n); x[n] = 0; put(P(L"dx.bin"), x, n + 1); CK(bn_unpack(&J, P(L"dx.bin"), T, pw, made, 2048) == BN_DAMAGED);
        size_t c = (1 << 20) + 20; memcpy(x + 96, b + 96 + c, c); memcpy(x + 96 + c, b + 96, c);      /* swap two pieces */
        put(P(L"dx.bin"), x, n); CK(bn_unpack(&J, P(L"dx.bin"), T, pw, made, 2048) == BN_DAMAGED);
        free(x); free(b);
    }
    CK(count(L"dx*") == 1); CK(count(L"*.part") == 0);           /* nothing half-made is left behind */
    BnPhase ph[3] = { BN_READING, BN_CHECKING, BN_OPENING };
    J.progress = cancel_at;
    for (int i = 0; i < 3; i++) {
        J.ctx = &ph[i]; J.cancel = 0;
        CK((i < 2 ? bn_pack(&J, it, 1, P(L"c.bin"), NULL, FALSE) : bn_unpack(&J, P(L"d.bin"), T, locked ? PW : NULL, made, 2048)) == BN_CANCEL);
    }
    J.progress = NULL; J.cancel = 0;
    CK(!exists(P(L"c.bin"))); CK(!exists(P(L"d"))); CK(count(L"*.part") == 0);
}

/* A hostile .bin whose checksums are right but whose names try to escape. */
static void hostile(void)
{
    wchar_t *it[1] = { _wcsdup(P(L"evil_name.txt")) }; put(it[0], "x", 1);
    CK(bn_pack(&J, it, 1, P(L"h.bin"), NULL, TRUE) == BN_OK);
    CK(bn_unpack(&J, P(L"h.bin"), T, NULL, made, 2048) == BN_OK);
    size_t n; uint8_t *b = get(P(L"h.bin"), &n);
    static const char *names[] = { "../../evil.tx", "C:\\evil_a.txt", "..\\evil_n.txt", "NUL.evil_name", "a//evil_n.txt" };
    for (int i = 0; i < 5; i++) {
        uint8_t *x = malloc(n), ix[8] = { 0 }, d[32]; memcpy(x, b, n); memcpy(x + 100 + 24, names[i], 13);
        uint32_t len = (uint32_t)(n - 96 - 20); BCRYPT_ALG_HANDLE a; BCRYPT_HASH_HANDLE h;
        BCryptOpenAlgorithmProvider(&a, L"SHA256", NULL, 0); BCryptCreateHash(a, &h, NULL, 0, NULL, 0, 0);
        BCryptHashData(h, x, 96, 0); BCryptHashData(h, ix, 8, 0); BCryptHashData(h, x + 96, 4, 0); BCryptHashData(h, x + 100, len, 0); BCryptFinishHash(h, d, 32, 0);
        BCryptDestroyHash(h); BCryptCloseAlgorithmProvider(a, 0); memcpy(x + n - 16, d, 16);
        put(P(L"hx.bin"), x, n); free(x);
        CK(bn_unpack(&J, P(L"hx.bin"), T, NULL, made, 2048) == BN_DAMAGED && wcsstr(J.err, L"unsafe"));
    }
    free(b);
    CK(count(L"hx*") == 1);
}

static void others(void)
{
    const wchar_t *e;
    CK(kind("%PDF-1.7 ....", 13, &e) == BK_KNOWN && !wcscmp(e, L".pdf"));
    CK(kind("PK\3\4aaaaaaaaaa", 14, &e) == BK_KNOWN && !wcscmp(e, L".zip"));
    CK(kind("PK\3\4 [Content_Types].xml word/document.xml", 43, &e) == BK_KNOWN && !wcscmp(e, L".docx"));
    CK(kind("just some words\n", 16, &e) == BK_KNOWN && !wcscmp(e, L".txt"));
    CK(kind("", 0, &e) == BK_INFO); CK(kind("\0\1\2\3", 4, &e) == BK_INFO);
    uint8_t mz[64] = "MZ"; CK(kind(mz, 64, &e) == BK_INFO && !e);
    uint8_t *r = noise(65536); CK(kind(r, 65536, &e) == BK_INFO); free(r);
    put(P(L"doc.bin"), "%PDF-1.7 hello", 14);
    put(P(L"doc.bin:Zone.Identifier"), "[ZoneTransfer]\r\nZoneId=3\r\n", 26);
    CK(bn_open_other(&J, P(L"doc.bin"), T, NULL, made, 2048) == BN_OK); CK(wcsstr(made, L"\\doc.pdf") && same(P(L"doc.bin"), M(L"")));
    CK(exists(P(L"doc.pdf:Zone.Identifier")));
    CK(bn_open_other(&J, P(L"doc.bin"), T, NULL, made, 2048) == BN_OK && wcsstr(made, L"\\doc (2).pdf"));
    put(P(L"prog.bin"), mz, 64); CK(bn_open_other(&J, P(L"prog.bin"), T, NULL, made, 2048) == BN_ERR);
    /* the "came from the internet" mark survives a BNIT .bin */
    put(P(L"h.bin:Zone.Identifier"), "[ZoneTransfer]\r\nZoneId=3\r\n", 26);
    CK(bn_unpack(&J, P(L"h.bin"), T, NULL, made, 2048) == BN_OK && exists(M(L"evil_name.txt:Zone.Identifier")));
    for (int i = 0; i < 3; i++) {
        uint8_t b[256]; size_t n = strlen(OSSL[i]) / 2; for (size_t k = 0; k < n; k++) { unsigned v; sscanf(OSSL[i] + 2 * k, "%2x", &v); b[k] = (uint8_t)v; }
        put(P(L"ssl.bin"), b, n);
        CK(bn_open_other(&J, P(L"ssl.bin"), T, L"open-sesame-1", made, 2048) == BN_OK); CK(wcsstr(made, L".txt") != NULL);
        size_t m; uint8_t *g = get(M(L""), &m); CK(g && m == 42 && !memcmp(g, "Hello from OpenSSL", 18)); free(g);
        CK(bn_open_other(&J, P(L"ssl.bin"), T, NULL, made, 2048) == BN_BADPASS);
        /* a wrong passphrase is refused, or at least never reported as certain */
        for (int w = 0; w < 6; w++) { wchar_t p[32]; swprintf(p, 32, L"wrong-%d", w); BnResult q = bn_open_other(&J, P(L"ssl.bin"), T, p, made, 2048); CK(q == BN_BADPASS || (q == BN_OK && wcsstr(J.note, L"could not confirm"))); }
    }
    /* a raw CD image, both sector types, and a music track after the data */
    for (int mode = 1; mode <= 2; mode++) {
        uint8_t *cd = calloc(1000, 2352), *iso = malloc(900 * 2048), *q = noise(900 * 2048); size_t off = mode == 2 ? 24 : 16;
        for (int s = 0; s < 900; s++) { uint8_t *x = cd + s * 2352; memset(x + 1, 255, 10); x[15] = (uint8_t)mode; memcpy(x + off, q + s * 2048, 2048); if (s == 16) memcpy(x + off + 1, "CD001", 5); memcpy(iso + s * 2048, x + off, 2048); }
        put(P(L"cd.bin"), cd, 1000 * 2352); put(P(L"want.iso"), iso, 900 * 2048);
        CK(bn_open_other(&J, P(L"cd.bin"), T, NULL, made, 2048) == BN_OK && same(P(L"want.iso"), M(L""))); CK(wcsstr(J.note, L"music") != NULL);
        free(cd); free(iso); free(q);
    }
    CK(count(L"*.part") == 0);
}

static uint8_t TB[65536]; static size_t TN;
static void entry(const char *name, char type, const char *link, const char *data)
{
    uint8_t *h = TB + TN; size_t n = strlen(data); unsigned sum = 0;
    memset(h, 0, 1024); strncpy((char *)h, name, 100); strcpy((char *)h + 100, "0000644"); sprintf((char *)h + 124, "%011o", (unsigned)n); strcpy((char *)h + 136, "14524733400");
    h[156] = (uint8_t)type; strncpy((char *)h + 157, link, 100); memcpy(h + 257, "ustar\00000", 8); memset(h + 148, ' ', 8);
    for (int i = 0; i < 512; i++) sum += h[i];
    sprintf((char *)h + 148, "%06o", sum); memcpy(h + 512, data, n); TN += 512 + (n + 511) / 512 * 512;
}
static BOOL text(const wchar_t *p, const char *want) { size_t n; uint8_t *b = get(p, &n); BOOL r = b && n == strlen(want) && !memcmp(b, want, n); free(b); return r; }

static void archives(void)
{
    static uint8_t b[8192]; size_t n = strlen(TGZ) / 2;
    for (size_t k = 0; k < n; k++) { unsigned v; sscanf(TGZ + 2 * k, "%2x", &v); b[k] = (uint8_t)v; }
    put(P(L"web.bin"), b, n); put(P(L"web.bin:Zone.Identifier"), "[ZoneTransfer]\r\nZoneId=3\r\n", 26);
    CK(bn_open_other(&J, P(L"web.bin"), T, L"open-sesame-1", made, 2048) == BN_OK);
    CK(wcsstr(made, L"\\web") && !wcschr(wcsrchr(made, L'\\'), L'.')); CK(J.files == 7); CK(J.skipped == 1);
    CK(text(M(L"site\\index.php"), "<?php echo 1;\n")); CK(text(M(L"site\\copy.php"), "<?php echo 1;\n")); CK(text(M(L"site\\a_b.txt"), "colon"));
    CK(text(M(L"site\\Readme"), "one")); CK(text(M(L"site\\readme (2)"), "two")); CK(exists(M(L"site\\deep\\er\\x.txt"))); CK(!exists(M(L"site\\link")));
    wchar_t lng[200] = L"site\\"; for (int i = 0; i < 120; i++) wcscat(lng, L"n"); wcscat(lng, L".txt"); CK(text(M(lng), "long"));
    CK(exists(M(L"site\\index.php:Zone.Identifier"))); CK(wcsstr(J.note, L"Left out: 1") && wcsstr(J.note, L"slightly") && wcsstr(J.note, L": 2."));
    FILETIME g; HANDLE h = CreateFileW(M(L"site\\index.php"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); GetFileTime(h, NULL, NULL, &g); CloseHandle(h);
    CK(((uint64_t)g.dwHighDateTime << 32 | g.dwLowDateTime) == (1700000000ull + 11644473600ull) * 10000000ull);
    CK(count(L"web*") == 2);                                     /* no .gz left lying about */
    CK(bn_open_other(&J, P(L"web.bin"), T, L"not-the-one", made, 2048) != BN_OK || wcsstr(J.note, L"could not confirm"));
    /* names that try to escape, and a link followed by a file through it */
    TN = 0; entry("../up.txt", '0', "", "bad"); entry("a/../../up.txt", '0', "", "bad"); entry("/abs/ok.txt", '0', "", "ok"); entry("C:/drive.txt", '0', "", "ok");
    entry("ln", '2', "..", ""); entry("ln/through.txt", '0', "", "in"); entry("hard", '1', "../lone.txt", ""); entry("NUL", '0', "", "nul"); entry("dot.", '0', "", "dot"); entry("dev", '3', "", "");
    memset(TB + TN, 0, 1024); put(P(L"esc.bin"), TB, TN + 1024);
    CK(bn_open_other(&J, P(L"esc.bin"), T, NULL, made, 2048) == BN_OK); CK(J.skipped == 5); CK(J.files == 5);
    CK(!exists(P(L"up.txt")) && !exists(P(L"through.txt")) && !exists(L"C:\\drive.txt"));
    CK(text(M(L"abs\\ok.txt"), "ok")); CK(text(M(L"C_\\drive.txt"), "ok")); CK(text(M(L"ln\\through.txt"), "in")); CK(text(M(L"_NUL"), "nul")); CK(text(M(L"dot_"), "dot")); CK(!exists(M(L"hard")));
    /* cut short, or a bad header: the archive itself is handed over, with the reason */
    put(P(L"cut.bin"), TB, TN - 700); CK(bn_open_other(&J, P(L"cut.bin"), T, NULL, made, 2048) == BN_OK && wcsstr(made, L"\\cut.tar") && wcsstr(J.note, L"could not unpack"));
    CK(same(P(L"cut.bin"), M(L""))); CK(!exists(P(L"cut")));
    TB[1024 + 5] ^= 1; put(P(L"sum.bin"), TB, TN + 1024); CK(bn_open_other(&J, P(L"sum.bin"), T, NULL, made, 2048) == BN_OK && wcsstr(made, L"\\sum.tar") && !exists(P(L"sum")));
    static BnPhase ph = BN_UNPACKING; J.progress = cancel_at; J.ctx = &ph;
    CK(bn_open_other(&J, P(L"web.bin"), T, L"open-sesame-1", made, 2048) == BN_CANCEL); J.progress = NULL; J.cancel = 0;
    CK(!exists(P(L"web (2)")) && !exists(P(L"web.gz")));
    CK(count(L"*.part") == 0);
}

static void big(void)
{
    /* 5 GB, so sizes past 4 GB are really exercised */
    HANDLE h = CreateFileW(P(L"big.dat"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); uint8_t *b = noise(1 << 20); DWORD w;
    for (uint64_t i = 0; i < 5120; i++) { memcpy(b, &i, 8); if (!WriteFile(h, b, 1 << 20, &w, NULL)) { puts("disk full"); break; } }
    CloseHandle(h); wchar_t *it[1] = { _wcsdup(P(L"big.dat")) }; ULONGLONG t = GetTickCount64();
    CK(bn_pack(&J, it, 1, P(L"big.bin"), PW, FALSE) == BN_OK); printf("pack and check 5 GB: %.1f s\n", (GetTickCount64() - t) / 1000.0); t = GetTickCount64();
    CK(bn_unpack(&J, P(L"big.bin"), T, PW, made, 2048) == BN_OK); printf("open 5 GB: %.1f s\n", (GetTickCount64() - t) / 1000.0);
    HANDLE f = CreateFileW(M(L"big.dat"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); uint8_t *c = malloc(1 << 20); int ok = f != INVALID_HANDLE_VALUE;
    for (uint64_t i = 0; ok && i < 5120; i++) { memcpy(b, &i, 8); if (!ReadFile(f, c, 1 << 20, &w, NULL) || w != 1 << 20 || memcmp(b, c, w)) ok = 0; }
    CK(ok && ReadFile(f, c, 1, &w, NULL) && w == 0); CloseHandle(f); free(b); free(c);
}

int main(int argc, char **argv)
{
    wchar_t t[MAX_PATH]; GetTempPathW(MAX_PATH, t); swprintf(T, MAX_PATH, L"%lsbnit-test-%lu", t, GetCurrentProcessId());
    if (!CreateDirectoryW(T, NULL)) return 2;
    const char *part = argc > 1 ? argv[1] : "all"; ULONGLONG t0 = GetTickCount64();
#define RUN(name, call) if (!strcmp(part, name) || !strcmp(part, "all")) { call; }
    RUN("names", roundtrip(); refusals())
    RUN("damage", damage(0, 0, 1))
    RUN("damage-locked", damage(1, argc > 3 ? atoi(argv[2]) : 0, argc > 3 ? atoi(argv[3]) : 1))
    RUN("others", hostile(); others())
    RUN("archives", archives())
    if (!strcmp(part, "big")) big();
    wchar_t c[600]; swprintf(c, 600, L"rmdir /s /q \"\\\\?\\%ls\"", T); _wsystem(c);
    printf("%-14s %d checks, %d failed, %.1f s\n", part, ran, bad, (GetTickCount64() - t0) / 1000.0);
    return bad != 0;
}
