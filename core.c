/* BNIT engine. The file format is described in FORMAT.md. */
#include "core.h"
#include "gz.h"
#include <bcrypt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>

#define HDR 96
#define CHUNK (1u << 20)
#define TAG 16
#define LASTBIT 0x80000000u
#define ITER 600000u
#define ITER_MIN 100000u
#define ITER_MAX 10000000u
#define PATHMAX 32000
static const uint8_t MAGIC[8] = { 'B','N','I','T','B','I','N', 0x1A };

/* ---------- small helpers ---------- */

static void *xalloc(size_t n) { void *p = calloc(1, n ? n : 1); if (!p) { MessageBoxW(NULL, L"BNIT ran out of memory.", L"BNIT", MB_ICONERROR); ExitProcess(1); } return p; }

static wchar_t *fmt(const wchar_t *f, ...)
{
    va_list a; va_start(a, f);
    int n = _vscwprintf(f, a); va_end(a);
    wchar_t *s = xalloc(((size_t)(n < 0 ? 0 : n) + 1) * sizeof *s);
    va_start(a, f); if (n >= 0) vswprintf(s, (size_t)n + 1, f, a); va_end(a);
    return s;
}

/* Drops the \\?\ prefix, for messages. */
static const wchar_t *show(const wchar_t *p) { return !wcsncmp(p, L"\\\\?\\UNC\\", 8) ? p + 7 : !wcsncmp(p, L"\\\\?\\", 4) ? p + 4 : p; }

static BnResult fail(BnJob *j, BnResult r, const wchar_t *f, ...)
{
    va_list a; va_start(a, f);
    _vsnwprintf_s(j->err, _countof(j->err), _TRUNCATE, f, a);
    va_end(a);
    return r;
}

static BnResult winfail(BnJob *j, DWORD e, const wchar_t *what, const wchar_t *path)
{
    wchar_t m[300] = L"";
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_MAX_WIDTH_MASK, NULL, e, 0, m, 300, NULL);
    return fail(j, BN_ERR, L"%ls\n%.500ls\n\n%ls", what, show(path), m);
}

wchar_t *bn_fullpath(const wchar_t *path)
{
    if (!wcsncmp(path, L"\\\\?\\", 4)) return fmt(L"%ls", path);
    DWORD n = GetFullPathNameW(path, 0, NULL, NULL);
    if (!n) return fmt(L"%ls", path);
    wchar_t *t = xalloc((n + 1) * sizeof *t);
    GetFullPathNameW(path, n + 1, t, NULL);
    size_t len = wcslen(t);
    if (len > 3 && t[len - 1] == L'\\') t[len - 1] = 0;
    wchar_t *r = !wcsncmp(t, L"\\\\", 2) ? fmt(L"\\\\?\\UNC\\%ls", t + 2) : fmt(L"\\\\?\\%ls", t);
    free(t);
    return r;
}

static const wchar_t *basename_of(const wchar_t *p) { const wchar_t *s = wcsrchr(p, L'\\'); return s ? s + 1 : p; }

static void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32(const uint8_t *p) { return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t get64(const uint8_t *p) { return get32(p) | (uint64_t)get32(p + 4) << 32; }

static BOOL write_all(HANDLE h, const void *p, DWORD n) { DWORD w; return WriteFile(h, p, n, &w, NULL) && w == n; }
/* Reads up to n bytes; short only at the end of the file. */
static BOOL read_upto(HANDLE h, void *p, DWORD n, DWORD *got)
{
    *got = 0;
    while (*got < n) {
        DWORD r;
        if (!ReadFile(h, (uint8_t *)p + *got, n - *got, &r, NULL)) return FALSE;
        if (!r) break;
        *got += r;
    }
    return TRUE;
}

static BOOL free_space_ok(const wchar_t *dir, uint64_t need)
{
    ULARGE_INTEGER a;
    return !GetDiskFreeSpaceExW(dir, &a, NULL, NULL) || a.QuadPart >= need;
}

static wchar_t *parent_of(const wchar_t *p)
{
    wchar_t *d = fmt(L"%ls", p), *s = wcsrchr(d, L'\\');
    if (s) s[1] = 0;
    return d;
}

/* A cloud or antivirus program may hold a new file for a moment, so try for a while. */
static BOOL move_retry(const wchar_t *a, const wchar_t *b, DWORD flags)
{
    for (int i = 0;; i++) {
        if (MoveFileExW(a, b, flags)) return TRUE;
        DWORD e = GetLastError();
        if ((e != ERROR_ACCESS_DENIED && e != ERROR_SHARING_VIOLATION) || i == 25) { SetLastError(e); return FALSE; }
        Sleep(200);
    }
}

/* ---------- encryption, all from Windows' own library ---------- */

typedef struct { BCRYPT_ALG_HANDLE alg; BCRYPT_KEY_HANDLE key; } Gcm;

static void gcm_close(Gcm *g)
{
    if (g->key) BCryptDestroyKey(g->key);
    if (g->alg) BCryptCloseAlgorithmProvider(g->alg, 0);
    g->key = NULL; g->alg = NULL;
}

static BOOL aes_open(Gcm *g, const wchar_t *mode, ULONG modelen, const uint8_t *key, ULONG n)
{
    g->alg = NULL; g->key = NULL;
    if (BCryptOpenAlgorithmProvider(&g->alg, BCRYPT_AES_ALGORITHM, NULL, 0) ||
        BCryptSetProperty(g->alg, BCRYPT_CHAINING_MODE, (PUCHAR)mode, modelen, 0) ||
        BCryptGenerateSymmetricKey(g->alg, &g->key, NULL, 0, (PUCHAR)key, n, 0)) { gcm_close(g); return FALSE; }
    return TRUE;
}

static BOOL pbkdf2(const wchar_t *hash, const uint8_t *pw, ULONG pn, const uint8_t *salt, ULONG sn, uint32_t iter, uint8_t *out, ULONG n)
{
    BCRYPT_ALG_HANDLE a;
    if (BCryptOpenAlgorithmProvider(&a, hash, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)) return FALSE;
    NTSTATUS s = BCryptDeriveKeyPBKDF2(a, (PUCHAR)pw, pn, (PUCHAR)salt, sn, iter, out, n, 0);
    BCryptCloseAlgorithmProvider(a, 0);
    return s == 0;
}

/* The passphrase as UTF-8. nfc makes accented letters the same whichever keyboard typed them. */
static uint8_t *pass_bytes(const wchar_t *pass, BOOL nfc, ULONG *n)
{
    wchar_t *w = NULL; int wl = (int)wcslen(pass);
    if (nfc && wl) {
        int k = NormalizeString(NormalizationC, pass, wl, NULL, 0);
        if (k > 0) {
            w = xalloc(((size_t)k + 1) * sizeof *w);
            k = NormalizeString(NormalizationC, pass, wl, w, k);
            if (k > 0) { pass = w; wl = k; }
        }
    }
    int b = wl ? WideCharToMultiByte(CP_UTF8, 0, pass, wl, NULL, 0, NULL, NULL) : 0;
    uint8_t *u = xalloc((size_t)b + 1);
    if (b) WideCharToMultiByte(CP_UTF8, 0, pass, wl, (char *)u, b, NULL, NULL);
    if (w) { SecureZeroMemory(w, wcslen(w) * sizeof *w); free(w); }
    *n = (ULONG)b;
    return u;
}

/* Turns the passphrase into the file key, and the check value kept in the header. */
static BOOL derive(const wchar_t *pass, const uint8_t *hdr, uint8_t key[32], uint8_t check[16])
{
    uint8_t dk[64]; ULONG n;
    uint8_t *pw = pass_bytes(pass, TRUE, &n);
    BOOL ok = pbkdf2(BCRYPT_SHA512_ALGORITHM, pw, n, hdr + 24, 32, get32(hdr + 16), dk, 64);
    memcpy(key, dk, 32); memcpy(check, dk + 32, 16);
    SecureZeroMemory(dk, sizeof dk); SecureZeroMemory(pw, n); free(pw);
    return ok;
}

/* ---------- the chunked stream ---------- */

typedef struct {
    HANDLE h;
    uint8_t hdr[HDR];
    BOOL locked, last;
    Gcm g;
    BCRYPT_ALG_HANDLE sha;
    uint8_t *plain, *disk;                 /* disk: length word, data, tag */
    uint32_t n, pos;
    uint64_t idx, raw;                     /* raw: bytes of the .bin handled so far */
} Stream;

static BOOL stream_alloc(Stream *s)
{
    s->plain = malloc(CHUNK); s->disk = malloc(CHUNK + 4 + TAG);
    return s->plain && s->disk && !BCryptOpenAlgorithmProvider(&s->sha, BCRYPT_SHA256_ALGORITHM, NULL, 0);
}

static void stream_free(Stream *s)
{
    gcm_close(&s->g);
    if (s->sha) BCryptCloseAlgorithmProvider(s->sha, 0);
    if (s->plain) { SecureZeroMemory(s->plain, CHUNK); free(s->plain); }
    free(s->disk);
    if (s->h && s->h != INVALID_HANDLE_VALUE) CloseHandle(s->h);
    memset(s, 0, sizeof *s);
}

/* Not locked: a SHA-256 checksum finds damage. It does not stop deliberate changes. */
static BOOL checksum(Stream *s, const uint8_t *lenword, const uint8_t *data, uint32_t n, uint8_t tag[TAG])
{
    BCRYPT_HASH_HANDLE h; uint8_t ix[8], d[32];
    put64(ix, s->idx);
    if (BCryptCreateHash(s->sha, &h, NULL, 0, NULL, 0, 0)) return FALSE;
    BOOL ok = !BCryptHashData(h, s->hdr, HDR, 0) && !BCryptHashData(h, ix, 8, 0) && !BCryptHashData(h, (PUCHAR)lenword, 4, 0)
           && !BCryptHashData(h, (PUCHAR)data, n, 0) && !BCryptFinishHash(h, d, 32, 0);
    BCryptDestroyHash(h);
    memcpy(tag, d, TAG);
    return ok;
}

static BOOL seal(Stream *s, BOOL enc, const uint8_t *lenword, uint8_t *in, uint32_t n, uint8_t *out, uint8_t tag[TAG])
{
    /* The key is new for every file, so a counter is a safe nonce: it never repeats. */
    uint8_t nonce[12] = { 0 }, aad[HDR + 4]; ULONG got;
    put64(nonce, s->idx);
    memcpy(aad, s->hdr, HDR); memcpy(aad + HDR, lenword, 4);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO m; BCRYPT_INIT_AUTH_MODE_INFO(m);
    m.pbNonce = nonce; m.cbNonce = 12; m.pbAuthData = aad; m.cbAuthData = sizeof aad; m.pbTag = tag; m.cbTag = TAG;
    NTSTATUS st = enc ? BCryptEncrypt(s->g.key, in, n, &m, NULL, 0, out, n, &got, 0)
                      : BCryptDecrypt(s->g.key, in, n, &m, NULL, 0, out, n, &got, 0);
    return st == 0 && got == n;
}

static BnResult flush_chunk(BnJob *j, Stream *s, BOOL last)
{
    put32(s->disk, s->n | (last ? LASTBIT : 0));
    uint8_t *data = s->disk + 4, *tag = data + s->n;
    BOOL ok;
    if (s->locked) ok = seal(s, TRUE, s->disk, s->plain, s->n, data, tag);
    else { memcpy(data, s->plain, s->n); ok = checksum(s, s->disk, data, s->n, tag); }
    if (!ok) return fail(j, BN_ERR, L"Windows could not lock the data.");
    if (!write_all(s->h, s->disk, 4 + s->n + TAG)) return fail(j, BN_ERR, GetLastError() == ERROR_DISK_FULL
        ? L"The disk is full, so the .bin was not made."
        : L"The .bin could not be written. The disk may be full, removed, or unable to hold a file this big (FAT32 drives stop at 4 GB).");
    s->idx++; s->n = 0;
    return BN_OK;
}

static BnResult put(BnJob *j, Stream *s, const void *p, size_t n)
{
    const uint8_t *b = p;
    while (n) {
        if (s->n == CHUNK) { BnResult r = flush_chunk(j, s, FALSE); if (r) return r; }
        size_t k = CHUNK - s->n; if (k > n) k = n;
        memcpy(s->plain + s->n, b, k); s->n += (uint32_t)k; b += k; n -= k;
    }
    return BN_OK;
}

static BnResult damaged(BnJob *j) { return fail(j, BN_DAMAGED, L"This .bin is damaged or incomplete. Ask for a fresh copy of it."); }

static BnResult next_chunk(BnJob *j, Stream *s)
{
    DWORD got;
    if (InterlockedCompareExchange(&j->cancel, 0, 0)) return BN_CANCEL;
    if (s->last) return damaged(j);
    if (!read_upto(s->h, s->disk, 4, &got)) return fail(j, BN_ERR, L"The .bin could not be read.");
    if (got != 4) return damaged(j);
    uint32_t w = get32(s->disk), n = w & ~LASTBIT;
    s->last = !!(w & LASTBIT);
    if (n == 0 || n > CHUNK || (!s->last && n != CHUNK)) return damaged(j);
    if (!read_upto(s->h, s->disk + 4, n + TAG, &got)) return fail(j, BN_ERR, L"The .bin could not be read.");
    if (got != n + TAG) return damaged(j);
    if (s->locked) { if (!seal(s, FALSE, s->disk, s->disk + 4, n, s->plain, s->disk + 4 + n)) return damaged(j); }
    else {
        uint8_t t[TAG];
        if (!checksum(s, s->disk, s->disk + 4, n, t)) return fail(j, BN_ERR, L"Windows could not check the data.");
        if (memcmp(t, s->disk + 4 + n, TAG)) return damaged(j);
        memcpy(s->plain, s->disk + 4, n);
    }
    s->idx++; s->n = n; s->pos = 0; s->raw += 4 + n + TAG;
    return BN_OK;
}

static BnResult take(BnJob *j, Stream *s, void *p, size_t n)
{
    uint8_t *b = p;
    while (n) {
        if (s->pos == s->n) { BnResult r = next_chunk(j, s); if (r) return r; }
        size_t k = s->n - s->pos; if (k > n) k = n;
        memcpy(b, s->plain + s->pos, k); s->pos += (uint32_t)k; b += k; n -= k;
    }
    return BN_OK;
}

/* ---------- names ---------- */

/* Every name inside a .bin must be an ordinary Windows name, so nothing can land outside its folder. */
BOOL bn_safe_path(const wchar_t *p)
{
    static const wchar_t *dev[] = { L"CON", L"PRN", L"AUX", L"NUL", L"CONIN$", L"CONOUT$", L"CLOCK$" };
    size_t total = wcslen(p);
    if (!total || total > PATHMAX) return FALSE;
    for (;;) {
        const wchar_t *e = wcschr(p, L'/'); size_t n = e ? (size_t)(e - p) : wcslen(p);
        if (n == 0 || n > 255 || p[n - 1] == L'.' || p[n - 1] == L' ') return FALSE;
        for (size_t i = 0; i < n; i++) if (p[i] < 32 || wcschr(L"\\:*?\"<>|", p[i])) return FALSE;
        size_t stem = 0; while (stem < n && p[stem] != L'.') stem++;
        while (stem && p[stem - 1] == L' ') stem--;
        for (size_t i = 0; i < _countof(dev); i++) if (stem == wcslen(dev[i]) && !_wcsnicmp(p, dev[i], stem)) return FALSE;
        if (stem == 4 && (!_wcsnicmp(p, L"COM", 3) || !_wcsnicmp(p, L"LPT", 3)) &&
            ((p[3] >= L'0' && p[3] <= L'9') || p[3] == 0xB9 || p[3] == 0xB2 || p[3] == 0xB3)) return FALSE;
        if (!e) return TRUE;
        p = e + 1;
    }
}

/* A path in parent that is not taken: "name.ext", then "name (2).ext" and so on. */
static wchar_t *free_name(const wchar_t *parent, const wchar_t *stem, const wchar_t *ext)
{
    size_t pl = wcslen(parent); const wchar_t *sep = pl && parent[pl - 1] == L'\\' ? L"" : L"\\";
    for (int i = 1;; i++) {
        wchar_t *p = i == 1 ? fmt(L"%ls%ls%ls%ls", parent, sep, stem, ext) : fmt(L"%ls%ls%ls (%d)%ls", parent, sep, stem, i, ext);
        if (GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES || i > 9999) return p;
        free(p);
    }
}

/* The .bin's own name without its ending, safe to use for a new file or folder. */
static wchar_t *stem_of(const wchar_t *bin)
{
    wchar_t *s = fmt(L"%.200ls", basename_of(bin)), *dot = wcsrchr(s, L'.');
    if (dot && dot != s) *dot = 0;
    size_t n = wcslen(s);
    while (n && (s[n - 1] == L'.' || s[n - 1] == L' ')) s[--n] = 0;
    if (!bn_safe_path(s) || wcschr(s, L'/')) { free(s); s = fmt(L"Opened"); }
    return s;
}

/* ---------- packing ---------- */

typedef struct { Stream *s; uint64_t done, total; uint8_t *io; BOOL count; } Pack;

static void tick(BnJob *j, BnPhase ph, uint64_t d, uint64_t t) { if (j->progress) j->progress(j->ctx, ph, d > t ? t : d, t); }

static BnResult record(BnJob *j, Pack *p, uint8_t type, const wchar_t *rel, uint64_t size, uint64_t mtime)
{
    if (!bn_safe_path(rel)) return fail(j, BN_ERR, L"This name can't be packed, because other computers could not open it:\n%.500ls", rel);
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, rel, -1, NULL, 0, NULL, NULL) - 1;
    if (n <= 0) return fail(j, BN_ERR, L"This name has characters that can't be saved:\n%.500ls", rel);
    char *u = xalloc((size_t)n + 1); uint8_t h[24] = { type };
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, rel, -1, u, n + 1, NULL, NULL);
    put32(h + 4, (uint32_t)n); put64(h + 8, size); put64(h + 16, mtime);
    BnResult r = put(j, p->s, h, 24);
    if (!r) r = put(j, p->s, u, (size_t)n);
    free(u);
    return r;
}

static BnResult pack_file(BnJob *j, Pack *p, const wchar_t *path, const wchar_t *rel)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) return winfail(j, GetLastError(), L"This file could not be read. If it is open in another program, close it and try again.", path);
    LARGE_INTEGER sz; FILETIME ft = { 0 };
    if (!GetFileSizeEx(h, &sz)) { BnResult r = winfail(j, GetLastError(), L"This file could not be read.", path); CloseHandle(h); return r; }
    GetFileTime(h, NULL, NULL, &ft);
    uint64_t left = (uint64_t)sz.QuadPart;
    BnResult r = record(j, p, 1, rel, left, (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime);
    while (!r && left) {
        if (InterlockedCompareExchange(&j->cancel, 0, 0)) { r = BN_CANCEL; break; }
        DWORD want = left > CHUNK ? CHUNK : (DWORD)left, got;
        if (!read_upto(h, p->io, want, &got)) { r = winfail(j, GetLastError(), L"This file could not be read.", path); break; }
        if (got != want) { r = fail(j, BN_ERR, L"This file changed while it was being packed. Try again:\n%.500ls", show(path)); break; }
        r = put(j, p->s, p->io, got);
        left -= got; p->done += got;
        tick(j, BN_READING, p->done, p->total);
    }
    CloseHandle(h);
    if (!r) j->files++;
    return r;
}

static BOOL is_link(DWORD attr, DWORD tag)
{
    /* OneDrive files are also "reparse points", but they are real files and must be packed. */
    return (attr & FILE_ATTRIBUTE_REPARSE_POINT) && IsReparseTagNameSurrogate(tag);
}

/* With p->count set it only adds up sizes. */
static BnResult walk(BnJob *j, Pack *p, const wchar_t *path, const wchar_t *rel, BOOL dir, uint64_t size)
{
    if (InterlockedCompareExchange(&j->cancel, 0, 0)) return BN_CANCEL;
    if (!dir) {
        if (p->count) { p->total += size; return BN_OK; }
        return pack_file(j, p, path, rel);
    }
    BnResult r = BN_OK;
    if (!p->count) { r = record(j, p, 2, rel, 0, 0); if (r) return r; j->dirs++; }
    size_t pl = wcslen(path); const wchar_t *sep = path[pl - 1] == L'\\' ? L"" : L"\\";
    wchar_t *pat = fmt(L"%ls%ls*", path, sep);
    WIN32_FIND_DATAW *fd = xalloc(sizeof *fd);
    HANDLE f = FindFirstFileExW(pat, FindExInfoBasic, fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    free(pat);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError(); free(fd);
        return e == ERROR_FILE_NOT_FOUND ? BN_OK : winfail(j, e, L"This folder could not be read.", path);
    }
    do {
        if (!wcscmp(fd->cFileName, L".") || !wcscmp(fd->cFileName, L"..")) continue;
        if (is_link(fd->dwFileAttributes, fd->dwReserved0)) { if (p->count) j->skipped++; continue; }
        wchar_t *cp = fmt(L"%ls%ls%ls", path, sep, fd->cFileName), *cr = fmt(L"%ls/%ls", rel, fd->cFileName);
        r = walk(j, p, cp, cr, !!(fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), (uint64_t)fd->nFileSizeHigh << 32 | fd->nFileSizeLow);
        free(cp); free(cr);
    } while (!r && FindNextFileW(f, fd));
    if (!r && GetLastError() != ERROR_NO_MORE_FILES) r = winfail(j, GetLastError(), L"This folder could not be read.", path);
    FindClose(f); free(fd);
    return r;
}

static BnResult open_stream(BnJob *j, Stream *s, const wchar_t *path, const wchar_t *pass);
static BnResult read_records(BnJob *j, Stream *s, const wchar_t *dest, const uint8_t *zone, DWORD zn, BnPhase ph, uint64_t total);

BnResult bn_pack(BnJob *j, wchar_t *const *items, int n, const wchar_t *outname, const wchar_t *pass, BOOL replace)
{
    Stream s = { 0 }; Pack p = { .s = &s, .count = TRUE };
    BnResult r = BN_OK;
    wchar_t *out = bn_fullpath(outname), *dir = parent_of(out), *part = NULL, **path = xalloc((size_t)n * sizeof *path), **rel = xalloc((size_t)n * sizeof *rel);
    BOOL *isdir = xalloc((size_t)n * sizeof *isdir), made = FALSE;
    j->files = j->dirs = j->skipped = 0; j->err[0] = j->note[0] = 0;
    if (n < 1) { r = fail(j, BN_ERR, L"Add a file or folder first."); goto done; }
    if (pass && wcslen(pass) < BN_MIN_PASS) { r = fail(j, BN_ERR, L"The passphrase needs at least %d characters.", BN_MIN_PASS); goto done; }

    for (int i = 0; i < n && !r; i++) {
        path[i] = bn_fullpath(items[i]);
        WIN32_FILE_ATTRIBUTE_DATA a;
        if (!GetFileAttributesExW(path[i], GetFileExInfoStandard, &a)) { r = winfail(j, GetLastError(), L"This could not be found.", path[i]); break; }
        isdir[i] = !!(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
        size_t pl = wcslen(path[i]);
        if (!_wcsicmp(path[i], out)) { r = fail(j, BN_ERR, L"The new .bin can't replace a file you are packing. Choose another name."); break; }
        if (isdir[i] && !_wcsnicmp(path[i], out, pl) && (path[i][pl - 1] == L'\\' || out[pl] == L'\\')) { r = fail(j, BN_ERR, L"Save the .bin somewhere outside the folder you are packing."); break; }
        const wchar_t *b = basename_of(path[i]);
        wchar_t *base = *b ? fmt(L"%ls", b) : fmt(L"Drive %lc", show(path[i])[0]);
        rel[i] = fmt(L"%ls", base);
        /* Two things with the same name from different folders: number the later one. */
        for (int k = 2, again = 1; again; k++) {
            again = 0;
            for (int q = 0; q < i; q++) if (!_wcsicmp(rel[q], rel[i])) again = 1;
            if (again) {
                free(rel[i]);
                const wchar_t *dot = isdir[i] ? NULL : wcsrchr(base, L'.');
                rel[i] = dot && dot != base ? fmt(L"%.*ls (%d)%ls", (int)(dot - base), base, k, dot) : fmt(L"%ls (%d)", base, k);
            }
        }
        free(base);
        r = walk(j, &p, path[i], rel[i], isdir[i], (uint64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow);
    }
    if (r) goto done;
    if (!free_space_ok(dir, p.total + p.total / 50000 + 65536)) { r = fail(j, BN_ERR, L"There is not enough free space on that drive for the .bin."); goto done; }

    memcpy(s.hdr, MAGIC, 8);
    put32(s.hdr + 8, 1); put32(s.hdr + 12, pass ? 1 : 0); put32(s.hdr + 20, CHUNK);
    if (pass) {
        uint8_t key[32];
        put32(s.hdr + 16, ITER);
        if (BCryptGenRandom(NULL, s.hdr + 24, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) { r = fail(j, BN_ERR, L"Windows could not make a random key."); goto done; }
        BOOL ok = derive(pass, s.hdr, key, s.hdr + 56) && aes_open(&s.g, BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, key, 32);
        SecureZeroMemory(key, 32);
        if (!ok) { r = fail(j, BN_ERR, L"Windows could not start the encryption."); goto done; }
        s.locked = TRUE;
    }
    p.io = malloc(CHUNK);
    if (!stream_alloc(&s) || !p.io) { r = fail(j, BN_ERR, L"There is not enough memory."); goto done; }
    part = free_name(dir, basename_of(out), L".part");
    s.h = CreateFileW(part, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (s.h == INVALID_HANDLE_VALUE) { r = winfail(j, GetLastError(), L"The .bin could not be created here. Choose another folder.", dir); goto done; }
    made = TRUE;
    if (!write_all(s.h, s.hdr, HDR)) { r = winfail(j, GetLastError(), L"The .bin could not be written.", out); goto done; }
    p.count = FALSE;
    for (int i = 0; i < n && !r; i++) r = walk(j, &p, path[i], rel[i], isdir[i], 0);
    uint8_t end[24] = { 0 };
    if (!r) r = put(j, &s, end, 24);
    if (!r) r = flush_chunk(j, &s, TRUE);
    if (!r && !FlushFileBuffers(s.h)) r = winfail(j, GetLastError(), L"The .bin could not be saved.", out);
    if (r) goto done;
    stream_free(&s);

    /* Read the whole thing back before calling it done. */
    uint64_t files = j->files, dirs = j->dirs;
    j->files = j->dirs = 0;
    r = open_stream(j, &s, part, pass);
    if (!r) {
        LARGE_INTEGER z; GetFileSizeEx(s.h, &z);
        r = read_records(j, &s, NULL, NULL, 0, BN_CHECKING, (uint64_t)z.QuadPart);
    }
    stream_free(&s);
    if (r == BN_CANCEL) goto done;
    if (r || files != j->files || dirs != j->dirs) { r = fail(j, BN_ERR, L"The new .bin did not pass its check, so it was removed. The disk may be failing. Your files are untouched."); goto done; }
    if (!move_retry(part, out, replace ? MOVEFILE_REPLACE_EXISTING : 0)) {
        DWORD e = GetLastError();
        r = e == ERROR_ALREADY_EXISTS || e == ERROR_FILE_EXISTS ? fail(j, BN_ERR, L"A file with that name already exists. Choose another name.") : winfail(j, e, L"The .bin could not be given its name.", out);
        goto done;
    }
    made = FALSE;
    if (j->skipped) swprintf(j->note, _countof(j->note), L"%llu shortcut-style links (symbolic links or junctions) were left out.", (unsigned long long)j->skipped);
done:
    stream_free(&s);
    if (made) DeleteFileW(part);
    if (p.io) { SecureZeroMemory(p.io, CHUNK); free(p.io); }
    for (int i = 0; i < n; i++) { free(path[i]); free(rel[i]); }
    free(path); free(rel); free(isdir); free(out); free(dir); free(part);
    return r;
}

/* ---------- opening ---------- */

static BnResult open_stream(BnJob *j, Stream *s, const wchar_t *path, const wchar_t *pass)
{
    DWORD got;
    memset(s, 0, sizeof *s);
    s->h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (s->h == INVALID_HANDLE_VALUE) return winfail(j, GetLastError(), L"The .bin could not be read.", path);
    if (!read_upto(s->h, s->hdr, HDR, &got)) return winfail(j, GetLastError(), L"The .bin could not be read.", path);
    if (got < 12 || memcmp(s->hdr, MAGIC, 8)) return fail(j, BN_ERR, L"This file was not made by BNIT.");
    if (get32(s->hdr + 8) != 1) return fail(j, BN_ERR, L"This .bin was made by a newer BNIT. Get the latest version to open it.");
    if (got != HDR) return damaged(j);
    uint32_t flags = get32(s->hdr + 12), iter = get32(s->hdr + 16);
    if (flags > 1 || get32(s->hdr + 20) != CHUNK) return damaged(j);
    s->locked = flags == 1; s->raw = HDR;
    if (s->locked) {
        uint8_t key[32], check[16];
        if (iter < ITER_MIN || iter > ITER_MAX) return damaged(j);
        if (!pass || !*pass) return fail(j, BN_BADPASS, L"This .bin is locked. Type its passphrase.");
        if (!derive(pass, s->hdr, key, check)) return fail(j, BN_ERR, L"Windows could not start the decryption.");
        BOOL right = !memcmp(check, s->hdr + 56, 16);
        BOOL ok = right && aes_open(&s->g, BCRYPT_CHAIN_MODE_GCM, sizeof BCRYPT_CHAIN_MODE_GCM, key, 32);
        SecureZeroMemory(key, 32);
        if (!right) return fail(j, BN_BADPASS, L"That passphrase is not right. Check Caps Lock and try again.");
        if (!ok) return fail(j, BN_ERR, L"Windows could not start the decryption.");
    }
    if (!stream_alloc(s)) return fail(j, BN_ERR, L"There is not enough memory.");
    return BN_OK;
}

/* Windows marks files that came from the internet. Pass the mark on to what comes out. */
static DWORD read_zone(const wchar_t *bin, uint8_t *buf, DWORD cap)
{
    wchar_t *z = fmt(L"%ls:Zone.Identifier", bin); DWORD n = 0;
    HANDLE h = CreateFileW(z, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { if (!read_upto(h, buf, cap, &n)) n = 0; CloseHandle(h); }
    free(z);
    return n;
}
static void write_zone(const wchar_t *path, const uint8_t *buf, DWORD n)
{
    if (!n) return;
    wchar_t *z = fmt(L"%ls:Zone.Identifier", path);
    HANDLE h = CreateFileW(z, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) { write_all(h, buf, n); CloseHandle(h); }
    free(z);
}

static void finish_file(const wchar_t *path, const uint8_t *zone, DWORD zn, uint64_t mt)
{
    write_zone(path, zone, zn);
    FILETIME ft = { (DWORD)mt, (DWORD)(mt >> 32) };
    HANDLE t = CreateFileW(path, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (t != INVALID_HANDLE_VALUE) { if (mt) SetFileTime(t, NULL, NULL, &ft); CloseHandle(t); }
}

/* dest NULL: only check everything, write nothing. */
static BnResult read_records(BnJob *j, Stream *s, const wchar_t *dest, const uint8_t *zone, DWORD zn, BnPhase ph, uint64_t total)
{
    BnResult r; uint8_t h[24];
    uint8_t *io = malloc(CHUNK);
    if (!io) return fail(j, BN_ERR, L"There is not enough memory.");
    for (;;) {
        if ((r = take(j, s, h, 24))) break;
        uint32_t n = get32(h + 4); uint64_t size = get64(h + 8), mt = get64(h + 16);
        if (h[0] == 0) {
            uint8_t x; DWORD got = 0;
            if (n || size || !s->last || s->pos != s->n || !read_upto(s->h, &x, 1, &got) || got) r = damaged(j);
            break;
        }
        if (h[0] > 2 || n == 0 || n > PATHMAX * 3 || (h[0] == 2 && size)) { r = damaged(j); break; }
        char *u = xalloc((size_t)n + 1); wchar_t *w = xalloc(((size_t)n + 1) * sizeof *w);
        r = take(j, s, u, n);
        if (!r && (strlen(u) != n || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, u, -1, w, (int)n + 1) || !bn_safe_path(w)))
            r = fail(j, BN_DAMAGED, L"This .bin holds an unsafe file name, so BNIT stopped. Nothing was kept.");
        free(u);
        wchar_t *path = NULL; HANDLE f = NULL;
        if (!r && dest) {
            for (wchar_t *c = w; *c; c++) if (*c == L'/') *c = L'\\';
            path = fmt(L"%ls\\%ls", dest, w);
            if (h[0] == 2) { if (!CreateDirectoryW(path, NULL)) r = winfail(j, GetLastError(), L"This folder could not be created.", path); }
            else {
                f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
                if (f == INVALID_HANDLE_VALUE) { r = winfail(j, GetLastError(), L"This file could not be created.", path); f = NULL; }
            }
        }
        while (!r && size) {
            DWORD k = size > CHUNK ? CHUNK : (DWORD)size;
            if ((r = take(j, s, io, k))) break;
            if (f && !write_all(f, io, k)) r = winfail(j, GetLastError(), L"This file could not be written.", path);
            size -= k;
            tick(j, ph, s->raw, total);
        }
        if (f) { CloseHandle(f); if (!r) finish_file(path, zone, zn, mt); }
        if (!r) { if (h[0] == 1) j->files++; else j->dirs++; }
        free(path); free(w);
        if (r) break;
    }
    SecureZeroMemory(io, CHUNK); free(io);
    return r;
}

/* Removes only a folder that BNIT itself has just created. */
static void remove_tree(const wchar_t *dir)
{
    wchar_t *pat = fmt(L"%ls\\*", dir); WIN32_FIND_DATAW *fd = xalloc(sizeof *fd);
    HANDLE f = FindFirstFileW(pat, fd);
    free(pat);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd->cFileName, L".") || !wcscmp(fd->cFileName, L"..")) continue;
            wchar_t *c = fmt(L"%ls\\%ls", dir, fd->cFileName);
            if (!(fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW(c);
            else if (is_link(fd->dwFileAttributes, fd->dwReserved0)) RemoveDirectoryW(c);
            else remove_tree(c);
            free(c);
        } while (FindNextFileW(f, fd));
        FindClose(f);
    }
    free(fd);
    RemoveDirectoryW(dir);
}

BnResult bn_unpack(BnJob *j, const wchar_t *binname, const wchar_t *parentname, const wchar_t *pass, wchar_t *madep, size_t cch)
{
    Stream s; uint8_t zone[2048];
    wchar_t *bin = bn_fullpath(binname), *parent = bn_fullpath(parentname), *stem = stem_of(bin), *part = NULL, *final = NULL;
    BOOL made = FALSE; LARGE_INTEGER z = { 0 };
    j->files = j->dirs = j->skipped = 0; j->err[0] = j->note[0] = 0; if (cch) madep[0] = 0;
    BnResult r = open_stream(j, &s, bin, pass);
    if (r) goto done;
    GetFileSizeEx(s.h, &z);
    if (!free_space_ok(parent, (uint64_t)z.QuadPart)) { r = fail(j, BN_ERR, L"There is not enough free space on that drive."); goto done; }
    part = free_name(parent, stem, L".part");
    if (!CreateDirectoryW(part, NULL)) { r = winfail(j, GetLastError(), L"A folder could not be created here. Choose another place.", parent); goto done; }
    made = TRUE;
    r = read_records(j, &s, part, zone, read_zone(bin, zone, sizeof zone), BN_OPENING, (uint64_t)z.QuadPart);
    if (r) goto done;
    final = free_name(parent, stem, L"");
    if (!move_retry(part, final, 0)) { r = winfail(j, GetLastError(), L"The new folder could not be given its name.", final); goto done; }
    made = FALSE;
    if (cch) _snwprintf_s(madep, cch, _TRUNCATE, L"%ls", show(final));
done:
    stream_free(&s);
    if (made) remove_tree(part);
    free(bin); free(parent); free(stem); free(part); free(final);
    return r;
}

/* ---------- other people's .bin files ---------- */

typedef struct { uint32_t at; uint8_t n; const char *sig; const wchar_t *what, *ext; } Sig;
static const Sig SIGS[] = {
    { 0, 5, "%PDF-", L"a PDF document", L".pdf" },
    { 0, 8, "\x89PNG\r\n\x1a\n", L"a PNG picture", L".png" },
    { 0, 3, "\xff\xd8\xff", L"a JPEG photo", L".jpg" },
    { 0, 6, "GIF87a", L"a GIF picture", L".gif" },
    { 0, 6, "GIF89a", L"a GIF picture", L".gif" },
    { 0, 4, "II*\0", L"a TIFF picture", L".tif" },
    { 0, 4, "MM\0*", L"a TIFF picture", L".tif" },
    { 0, 6, "7z\xbc\xaf\x27\x1c", L"a 7-Zip archive", L".7z" },
    { 0, 6, "Rar!\x1a\x07", L"a RAR archive", L".rar" },
    { 0, 3, "\x1f\x8b\x08", L"a GZIP compressed file", L".gz" },
    { 0, 6, "\xfd" "7zXZ\0", L"an XZ compressed file", L".xz" },
    { 0, 4, "\x28\xb5\x2f\xfd", L"a Zstandard compressed file", L".zst" },
    { 257, 5, "ustar", L"a TAR archive", L".tar" },
    { 32769, 5, "CD001", L"a CD or DVD image", L".iso" },
    { 0, 16, "SQLite format 3\0", L"an SQLite database", L".sqlite" },
    { 0, 8, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", L"an older Office file (Word, Excel or PowerPoint)", NULL },
    { 0, 5, "{\\rtf", L"a rich text document", L".rtf" },
    { 0, 4, "fLaC", L"a FLAC sound file", L".flac" },
    { 0, 4, "OggS", L"an Ogg sound file", L".ogg" },
    { 0, 3, "ID3", L"an MP3 sound file", L".mp3" },
    { 0, 4, "\x1a\x45\xdf\xa3", L"a Matroska or WebM video", L".mkv" },
    { 0, 4, "GGUF", L"an AI model (GGUF)", L".gguf" },
    { 0, 8, "ANDROID!", L"an Android boot image (device software)", NULL },
    { 0, 4, "\x3a\xff\x26\xed", L"an Android system image (device software)", NULL },
    { 0, 4, "\x27\x05\x19\x56", L"device software (U-Boot image)", NULL },
    { 0, 4, "hsqs", L"device software (SquashFS)", NULL },
    { 0, 4, "\x7f" "ELF", L"a program for Linux or a device", NULL },
    { 0, 6, "LUKS\xba\xbe", L"an encrypted Linux disk (LUKS)", NULL },
    { 0, 21, "age-encryption.org/v1", L"a file locked with the \"age\" program", NULL },
    { 0, 27, "-----BEGIN PGP MESSAGE-----", L"a file locked with PGP or GPG", NULL },
};

static BOOL has(const uint8_t *p, size_t n, const char *s)
{
    size_t k = strlen(s);
    for (size_t i = 0; i + k <= n; i++) if (p[i] == (uint8_t)s[0] && !memcmp(p + i, s, k)) return TRUE;
    return FALSE;
}

static const uint8_t CDSYNC[12] = { 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 0 };

static BOOL looks_text(const uint8_t *p, size_t n)
{
    if (!n) return FALSE;
    if (n > 4096) n = 4096;
    for (size_t i = 0; i < n; i++) if ((p[i] < 32 && p[i] != 9 && p[i] != 10 && p[i] != 13 && p[i] != 12) || p[i] == 127) return FALSE;
    /* Allow a UTF-8 letter to be cut at the end of the sample. */
    for (int cut = 0; cut < 4 && (size_t)cut < n; cut++) if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)p, (int)(n - cut), NULL, 0)) return TRUE;
    return FALSE;
}

void bn_identify_bytes(const uint8_t *p, size_t n, uint64_t size, BnInfo *o)
{
#define IS(k, w, e) do { o->kind = k; o->what = w; o->ext = e; return; } while (0)
    if (n >= 12 && !memcmp(p, MAGIC, 8)) {
        if (get32(p + 8) != 1) IS(BK_BNIT_NEWER, L"a BNIT file made by a newer version", NULL);
        if (n >= 16 && get32(p + 12) == 1) IS(BK_BNIT_LOCKED, L"a BNIT file, locked with a passphrase", NULL);
        IS(BK_BNIT, L"a BNIT file, not locked", NULL);
    }
    if (n == 0) IS(BK_INFO, L"empty: there is nothing inside", NULL);
    if (n >= 16 && !memcmp(p, "Salted__", 8)) IS(BK_OPENSSL, L"a file locked with OpenSSL", NULL);
    if (n >= 4 && (!memcmp(p, "PK\3\4", 4) || !memcmp(p, "PK\5\6", 4))) {
        size_t k = n > 65536 ? 65536 : n;
        if (has(p, k, "AndroidManifest.xml")) IS(BK_KNOWN, L"an Android app", L".apk");
        if (has(p, k, "[Content_Types].xml")) {
            if (has(p, k, "word/")) IS(BK_KNOWN, L"a Word document", L".docx");
            if (has(p, k, "xl/")) IS(BK_KNOWN, L"an Excel workbook", L".xlsx");
            if (has(p, k, "ppt/")) IS(BK_KNOWN, L"a PowerPoint presentation", L".pptx");
        }
        IS(BK_KNOWN, L"a ZIP archive", L".zip");
    }
    for (size_t i = 0; i < _countof(SIGS); i++) {
        const Sig *s = &SIGS[i];
        if (n >= (size_t)s->at + s->n && !memcmp(p + s->at, s->sig, s->n)) IS(s->ext ? BK_KNOWN : BK_INFO, s->what, s->ext);
    }
    if (n >= 12 && !memcmp(p, "RIFF", 4)) {
        if (!memcmp(p + 8, "WAVE", 4)) IS(BK_KNOWN, L"a WAV sound file", L".wav");
        if (!memcmp(p + 8, "AVI ", 4)) IS(BK_KNOWN, L"an AVI video", L".avi");
        if (!memcmp(p + 8, "WEBP", 4)) IS(BK_KNOWN, L"a WebP picture", L".webp");
    }
    if (n >= 12 && !memcmp(p + 4, "ftyp", 4)) {
        if (!memcmp(p + 8, "heic", 4) || !memcmp(p + 8, "mif1", 4)) IS(BK_KNOWN, L"an HEIC photo", L".heic");
        if (!memcmp(p + 8, "avif", 4)) IS(BK_KNOWN, L"an AVIF picture", L".avif");
        IS(BK_KNOWN, L"an MP4 video or sound file", L".mp4");
    }
    if (n >= 26 && p[0] == 'B' && p[1] == 'M' && get32(p + 2) == size && get32(p + 14) >= 12 && get32(p + 14) <= 124) IS(BK_KNOWN, L"a BMP picture", L".bmp");
    if (n >= 10 && !memcmp(p, "BZh", 3) && !memcmp(p + 4, "\x31\x41\x59\x26\x53\x59", 6)) IS(BK_KNOWN, L"a BZIP2 compressed file", L".bz2");
    if (n >= 64 && p[0] == 'M' && p[1] == 'Z') IS(BK_INFO, L"a Windows or DOS program. BNIT never runs or unpacks programs", NULL);
    if (n >= 2352 && !memcmp(p, CDSYNC, 12)) {
        size_t d = p[15] == 2 ? 24 : 16;
        if (n >= 2352 * 16 + 32 && !memcmp(p + 2352 * 16 + d + 1, "CD001", 5)) IS(BK_RAWCD, L"a raw CD image", L".iso");
        IS(BK_INFO, L"a raw CD image of a type BNIT can't convert (perhaps a game console disc)", NULL);
    }
    if (looks_text(p, n)) IS(BK_KNOWN, L"plain text", L".txt");
    if (n >= 512 && p[510] == 0x55 && p[511] == 0xAA) IS(BK_INFO, L"a copy of a whole disk or memory card", NULL);
    if (n >= 4096) {
        double c[256] = { 0 }, e = 0;
        for (size_t i = 0; i < n; i++) c[p[i]]++;
        for (int i = 0; i < 256; i++) if (c[i] > 0) e -= c[i] / (double)n * log2(c[i] / (double)n);
        if (e > 7.9) IS(BK_INFO, L"scrambled or tightly compressed data. Only the program that made it can open it", NULL);
    }
    IS(BK_INFO, L"data of a type BNIT doesn't know. Ask who made it which program opens it", NULL);
#undef IS
}

BOOL bn_identify(const wchar_t *name, BnInfo *info, wchar_t *err, size_t cch)
{
    wchar_t *path = bn_fullpath(name); uint8_t *b = xalloc(65536); DWORD got = 0; LARGE_INTEGER z = { 0 };
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && GetFileSizeEx(h, &z) && read_upto(h, b, 65536, &got);
    if (!ok && err) { BnJob *j = xalloc(sizeof *j); winfail(j, GetLastError(), L"This file could not be read.", path); _snwprintf_s(err, cch, _TRUNCATE, L"%ls", j->err); free(j); }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (ok) bn_identify_bytes(b, got, (uint64_t)z.QuadPart, info);
    free(b); free(path);
    return ok;
}

/* The ways "openssl enc" turns a passphrase into a key. */
static BOOL ossl_kdf(int kind, const uint8_t *pw, ULONG n, const uint8_t *salt, uint8_t out[48])
{
    static const uint32_t it[] = { 10000, 100000, 600000 };
    if (kind < 3) return pbkdf2(BCRYPT_SHA256_ALGORITHM, pw, n, salt, 8, it[kind], out, 48);
    ULONG hl = kind == 3 ? 32 : 16; BCRYPT_ALG_HANDLE a;
    if (BCryptOpenAlgorithmProvider(&a, kind == 3 ? BCRYPT_SHA256_ALGORITHM : BCRYPT_MD5_ALGORITHM, NULL, 0)) return FALSE;
    uint8_t *m = xalloc(hl + n + 8), d[32]; ULONG have = 0; BOOL ok = TRUE;
    while (ok && have < 48) {
        ULONG k = have ? hl : 0;
        if (k) memcpy(m, d, hl);
        memcpy(m + k, pw, n); memcpy(m + k + n, salt, 8);
        BCRYPT_HASH_HANDLE h = NULL;
        ok = !BCryptCreateHash(a, &h, NULL, 0, NULL, 0, 0) && !BCryptHashData(h, m, k + n + 8, 0) && !BCryptFinishHash(h, d, hl, 0);
        if (h) BCryptDestroyHash(h);
        ULONG c = 48 - have < hl ? 48 - have : hl;
        memcpy(out + have, d, c); have += c;
    }
    SecureZeroMemory(m, hl + n + 8); SecureZeroMemory(d, 32); free(m);
    BCryptCloseAlgorithmProvider(a, 0);
    return ok;
}

static BOOL cbc(Gcm *g, uint8_t *iv, uint8_t *b, ULONG n) { ULONG got; return !BCryptDecrypt(g->key, b, n, NULL, iv, 16, b, n, &got, 0) && got == n; }
static int padding(const uint8_t *last) { int p = last[15]; if (p < 1 || p > 16) return 0; for (int i = 16 - p; i < 16; i++) if (last[i] != p) return 0; return p; }

/* Finds the settings that fit. Returns 0 none, 1 plausible only, 2 the content is recognisable. */
static int ossl_find(HANDLE h, uint64_t size, const wchar_t *pass, uint8_t key[32], ULONG *kl, uint8_t iv[16])
{
    uint8_t head[16], tail[32], *first = xalloc(65536), *t = xalloc(65536), m[48]; DWORD got, fn; int best = 0; ULONG n;
    uint64_t body = size - 16; LARGE_INTEGER at = { 0 };
    uint8_t *pw = pass_bytes(pass, FALSE, &n);
    if (!SetFilePointerEx(h, at, NULL, FILE_BEGIN) || !read_upto(h, head, 16, &got) || got != 16 || !read_upto(h, first, 65536, &fn)) goto done;
    at.QuadPart = (LONGLONG)(size - (body >= 32 ? 32 : 16));
    DWORD tl = body >= 32 ? 32 : 16;
    if (!SetFilePointerEx(h, at, NULL, FILE_BEGIN) || !read_upto(h, tail, tl, &got) || got != tl) goto done;
    for (int k = 0; k < 5 && best < 2; k++) {
        if (!ossl_kdf(k, pw, n, head + 8, m)) continue;
        for (ULONG l = 32; l >= 16 && best < 2; l -= 8) {
            Gcm g; uint8_t v[16], b[16];
            if (!aes_open(&g, BCRYPT_CHAIN_MODE_CBC, sizeof BCRYPT_CHAIN_MODE_CBC, m, l)) continue;
            memcpy(v, tl == 32 ? tail : m + l, 16); memcpy(b, tail + tl - 16, 16);
            int pad = cbc(&g, v, b, 16) ? padding(b) : 0;
            if (pad) {
                BnInfo in; ULONG fl = fn & ~15u; int score = 1;
                memcpy(v, m + l, 16); memcpy(t, first, fl);
                if (fl && cbc(&g, v, t, fl)) {
                    size_t plain = fl == body ? fl - (ULONG)pad : fl;
                    bn_identify_bytes(t, plain, body - (uint64_t)pad, &in);
                    if (in.kind != BK_INFO && plain >= 4) score = 2;
                }
                if (score > best) { best = score; memcpy(key, m, l); memcpy(iv, m + l, 16); *kl = l; }
            }
            gcm_close(&g);
        }
    }
done:
    SecureZeroMemory(pw, n); SecureZeroMemory(m, 48); SecureZeroMemory(t, 65536);
    free(pw); free(first); free(t);
    return best;
}

/* ---------- .gz and .tar, unpacked all the way ---------- */

typedef struct { BnJob *j; HANDLE h; Gz *gz; uint64_t raw, total; uint8_t *buf; uint32_t n, pos; } Src;

static int src_raw(void *ctx, uint8_t *b, uint32_t cap)
{
    Src *s = ctx; DWORD got;
    if (InterlockedCompareExchange(&s->j->cancel, 0, 0) || !read_upto(s->h, b, cap, &got)) return -1;
    s->raw += got;
    tick(s->j, BN_UNPACKING, s->raw, s->total);
    return (int)got;
}

static BnResult src_fill(Src *s)
{
    int n = s->gz ? gz_read(s->gz, s->buf, CHUNK) : src_raw(s, s->buf, CHUNK);
    s->pos = 0; s->n = n > 0 ? (uint32_t)n : 0;
    if (n >= 0) return BN_OK;
    if (InterlockedCompareExchange(&s->j->cancel, 0, 0)) return BN_CANCEL;
    return s->gz && n == -1 ? fail(s->j, BN_DAMAGED, L"The compressed data is damaged or incomplete.") : fail(s->j, BN_ERR, L"The file could not be read.");
}

/* Hands the next n bytes to f (if any) and to p (if any). */
static BnResult src_take(Src *s, uint8_t *p, HANDLE f, uint64_t n)
{
    while (n) {
        if (s->pos == s->n) {
            BnResult r = src_fill(s);
            if (r) return r;
            if (!s->n) return fail(s->j, BN_DAMAGED, L"The archive is damaged or incomplete.");
        }
        uint32_t k = s->n - s->pos; if (k > n) k = (uint32_t)n;
        if (p) { memcpy(p, s->buf + s->pos, k); p += k; }
        if (f && !write_all(f, s->buf + s->pos, k)) return fail(s->j, BN_ERR, GetLastError() == ERROR_DISK_FULL ? L"The disk is full." : L"A file could not be written.");
        s->pos += k; n -= k;
    }
    return BN_OK;
}

/* A number in a TAR header: octal text, or binary if the top bit is set. */
static BOOL tar_num(const uint8_t *p, int n, uint64_t *v)
{
    *v = 0;
    if (p[0] == 0x80) { for (int i = 1; i < n; i++) { if (*v >> 55) return FALSE; *v = *v << 8 | p[i]; } return TRUE; }
    int i = 0;
    while (i < n && p[i] == ' ') i++;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) *v = *v << 3 | (uint64_t)(p[i] - '0');
    return i == n || p[i] == 0 || p[i] == ' ';
}

/* Turns a TAR name into a safe relative Windows path. NULL if it tries to leave the folder. Empty means the folder itself. */
static wchar_t *tar_path(const char *u, BOOL *changed)
{
    int n = MultiByteToWideChar(CP_UTF8, 0, u, -1, NULL, 0);
    wchar_t *w = xalloc(((size_t)n + 1) * sizeof *w), *out = xalloc(((size_t)n * 2 + 4) * sizeof *out), *o = out, *p = w;
    MultiByteToWideChar(CP_UTF8, 0, u, -1, w, n);
    while (*p) {
        wchar_t *e = wcschr(p, L'/'), *next = e ? e + 1 : p + wcslen(p);
        if (e) *e = 0;
        size_t k = wcslen(p);
        if (k && wcscmp(p, L".")) {
            if (!wcscmp(p, L"..") || k > 250) { free(w); free(out); return NULL; }
            if (o != out) *o++ = L'\\';
            wchar_t *c = o;
            for (size_t i = 0; i < k; i++) { if (p[i] < 32 || wcschr(L"\\:*?\"<>|", p[i])) { *o++ = L'_'; *changed = TRUE; } else *o++ = p[i]; }
            if (o[-1] == L'.' || o[-1] == L' ') { o[-1] = L'_'; *changed = TRUE; }
            *o = 0;
            if (!bn_safe_path(c)) { memmove(c + 1, c, (k + 1) * sizeof *c); *c = L'_'; o++; *changed = TRUE; }   /* NUL, CON and the like */
        }
        p = next;
    }
    free(w);
    return out;
}

/* Makes every folder on the way to path, below its first skip characters. */
static BOOL make_dirs(BnJob *j, wchar_t *path, size_t skip, BOOL self)
{
    for (wchar_t *c = path + skip;; c++) {
        if (*c && *c != L'\\') continue;
        wchar_t was = *c;
        if (!was && !self) return TRUE;
        *c = 0;
        BOOL ok = CreateDirectoryW(path, NULL); DWORD e = ok ? 0 : GetLastError();
        if (ok) j->dirs++;
        else if (e == ERROR_ALREADY_EXISTS) { DWORD a = GetFileAttributesW(path); ok = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY); }
        *c = was;
        if (!ok) { SetLastError(e); return FALSE; }
        if (!was) return TRUE;
    }
}

/* Linux allows "Readme" next to "readme"; Windows does not. Numbers the later one in path. */
static HANDLE create_free(wchar_t **path, BOOL *changed)
{
    wchar_t *base = *path;
    for (int i = 1;; i++) {
        wchar_t *p = base;
        if (i > 1) {
            const wchar_t *b = basename_of(base), *dot = wcsrchr(b, L'.');
            if (!dot || dot == b) dot = b + wcslen(b);
            p = fmt(L"%.*ls (%d)%ls", (int)(dot - base), base, i, dot);
        }
        HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD e = GetLastError();
        if (h != INVALID_HANDLE_VALUE || e != ERROR_FILE_EXISTS || i > 9999) {
            if (p != base) { free(base); *changed = TRUE; }
            *path = p; SetLastError(e);
            return h;
        }
        if (p != base) free(p);
    }
}

/* Reads the "length key=value" lines that newer TAR files put before an entry. */
static BOOL tar_pax(char *b, size_t n, char **name, char **link, uint64_t *size, BOOL *hassize, uint64_t *mtime)
{
    size_t at = 0;
    while (at < n && b[at]) {
        char *e; unsigned long k = strtoul(b + at, &e, 10);
        if (*e != ' ' || k > n - at || b + at + k <= e + 1 || b[at + k - 1] != '\n') return FALSE;
        b[at + k - 1] = 0;
        char *key = e + 1, *v = strchr(key, '=');
        if (!v) return FALSE;
        *v++ = 0;
        if (!strcmp(key, "path")) { free(*name); *name = _strdup(v); }
        else if (!strcmp(key, "linkpath")) { free(*link); *link = _strdup(v); }
        else if (!strcmp(key, "size")) { *size = strtoull(v, NULL, 10); *hassize = TRUE; }
        else if (!strcmp(key, "mtime")) *mtime = v[0] == '-' ? 0 : strtoull(v, NULL, 10);
        else if (!strncmp(key, "GNU.sparse", 10)) return FALSE;
        at += k;
    }
    return TRUE;
}

static BnResult read_tar(Src *s, const wchar_t *dest, const uint8_t *zone, DWORD zn)
{
    BnJob *j = s->j; BnResult r = BN_OK; uint8_t h[512];
    char *lname = NULL, *llink = NULL; uint64_t psize = 0, pmtime = 0, skipped = 0, renamed = 0; BOOL hassize = FALSE;
    size_t dl = wcslen(dest) + 1;
    for (;;) {
        if (InterlockedCompareExchange(&j->cancel, 0, 0)) { r = BN_CANCEL; break; }
        if (s->pos == s->n) { if ((r = src_fill(s))) break; if (!s->n) break; }      /* no end mark: some programs leave it out */
        if ((r = src_take(s, h, NULL, 512))) break;
        uint64_t sum, want = 0, size, mt; BOOL zero = TRUE;
        for (int i = 0; i < 512; i++) { want += i >= 148 && i < 156 ? ' ' : h[i]; if (h[i]) zero = FALSE; }
        if (zero) {
            /* Read to the very end, so a .gz gets its damage check. */
            do { s->pos = s->n; r = src_fill(s); } while (!r && s->n);
            break;
        }
        if (!tar_num(h + 148, 8, &sum) || sum != want || !tar_num(h + 124, 12, &size)) { r = fail(j, BN_DAMAGED, L"The archive is damaged."); break; }
        if (!tar_num(h + 136, 12, &mt)) mt = 0;
        char type = (char)h[156];
        if (type == 'L' || type == 'K' || type == 'x' || type == 'g') {
            if (size > CHUNK) { r = fail(j, BN_DAMAGED, L"The archive is damaged."); break; }
            char *b = xalloc((size_t)size + 1);
            r = src_take(s, (uint8_t *)b, NULL, size);
            if (!r) r = src_take(s, NULL, NULL, (512 - size % 512) % 512);
            if (!r && type == 'L') { free(lname); lname = b; b = NULL; }
            else if (!r && type == 'K') { free(llink); llink = b; b = NULL; }
            else if (!r && type == 'x' && !tar_pax(b, (size_t)size, &lname, &llink, &psize, &hassize, &pmtime)) r = fail(j, BN_ERR, L"The archive uses a feature BNIT doesn't support.");
            free(b);
            if (r) break;
            continue;
        }
        if (type == 'S' || type == 'M') { r = fail(j, BN_ERR, L"The archive uses a feature BNIT doesn't support."); break; }
        if (hassize) size = psize;
        if (pmtime) mt = pmtime;
        char shortn[260], shortl[101];
        _snprintf_s(shortl, sizeof shortl, _TRUNCATE, "%.100s", (char *)h + 157);
        if (h[345] && !memcmp(h + 257, "ustar\0", 6)) _snprintf_s(shortn, sizeof shortn, _TRUNCATE, "%.155s/%.100s", (char *)h + 345, (char *)h);
        else _snprintf_s(shortn, sizeof shortn, _TRUNCATE, "%.100s", (char *)h);
        const char *name = lname ? lname : shortn, *link = llink ? llink : shortl;
        BOOL dir = type == '5' || ((type == 0 || type == '0') && *name && name[strlen(name) - 1] == '/');
        BOOL file = !dir && (type == 0 || type == '0' || type == '7'), changed = FALSE;
        wchar_t *rel = tar_path(name, &changed);
        if (type >= '1' && type <= '6') size = 0;                 /* links, devices and folders carry no data */
        if (!rel || (!dir && !file && type != '1') || (!*rel && !dir)) { skipped++; r = src_take(s, NULL, NULL, size); }
        else if (*rel) {
            wchar_t *path = fmt(L"%ls\\%ls", dest, rel);
            if (!make_dirs(j, path, dl, dir)) r = winfail(j, GetLastError(), L"A folder could not be created.", path);
            else if (type == '1') {
                /* A second name for a file that came earlier: make a copy. */
                BOOL c2 = FALSE; wchar_t *lr = tar_path(link, &c2), *from = lr && *lr ? fmt(L"%ls\\%ls", dest, lr) : NULL;
                if (from && CopyFileW(from, path, TRUE)) j->files++; else skipped++;
                free(lr); free(from);
            } else if (file) {
                HANDLE f = create_free(&path, &changed);
                if (f == INVALID_HANDLE_VALUE) r = winfail(j, GetLastError(), L"A file could not be created.", path);
                else {
                    r = src_take(s, NULL, f, size);
                    CloseHandle(f);
                    if (!r) { finish_file(path, zone, zn, mt && mt < 1ull << 36 ? (mt + 11644473600ull) * 10000000ull : 0); j->files++; }
                }
            }
            free(path);
            if (changed) renamed++;
        }
        free(rel);
        if (!r) r = src_take(s, NULL, NULL, (512 - size % 512) % 512);
        free(lname); free(llink); lname = llink = NULL; hassize = FALSE; pmtime = 0;
        if (r) break;
    }
    free(lname); free(llink);
    if (!r && (skipped || renamed)) {
        size_t k = 0;
        if (skipped) k = (size_t)swprintf(j->note, _countof(j->note), L"Left out: %llu links or special items that Windows can't use safely.", (unsigned long long)skipped);
        if (renamed) swprintf(j->note + k, _countof(j->note) - k, L"%lsNames changed slightly because Windows doesn't allow them: %llu.", k ? L"\n" : L"", (unsigned long long)renamed);
    }
    j->skipped = skipped;
    return r;
}

static BOOL is_archive(const wchar_t *ext) { return ext && (!wcscmp(ext, L".gz") || !wcscmp(ext, L".tar")); }

/* Unpacks a .gz, .tar or .tar.gz into a new folder, or a new file if only one thing was compressed. */
static BnResult unpack_archive(BnJob *j, const wchar_t *path, const wchar_t *parent, const wchar_t *stem0, const uint8_t *zone, DWORD zn, wchar_t **final, BOOL *checked)
{
    Src s = { .j = j }; BnResult r; BnInfo in; LARGE_INTEGER z = { 0 }; DWORD got; uint8_t two[2] = { 0 };
    wchar_t *stem = fmt(L"%ls", stem0), *dot = wcsrchr(stem, L'.'), *part = NULL; int made = 0;
    if (dot && dot != stem && (!_wcsicmp(dot, L".tar") || !_wcsicmp(dot, L".tgz") || !_wcsicmp(dot, L".gz"))) *dot = 0;
    dot = wcsrchr(stem, L'.');
    if (dot && dot != stem && !_wcsicmp(dot, L".tar")) *dot = 0;
    s.buf = malloc(CHUNK);
    s.h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (s.h == INVALID_HANDLE_VALUE || !GetFileSizeEx(s.h, &z) || !read_upto(s.h, two, 2, &got)) { r = winfail(j, GetLastError(), L"The file could not be read.", path); goto done; }
    s.total = (uint64_t)z.QuadPart; z.QuadPart = 0; SetFilePointerEx(s.h, z, NULL, FILE_BEGIN);
    *checked = two[0] == 0x1F && two[1] == 0x8B;
    if (*checked) s.gz = gz_new(src_raw, &s);
    if (!s.buf || (*checked && !s.gz)) { r = fail(j, BN_ERR, L"There is not enough memory."); goto done; }
    if ((r = src_fill(&s))) goto done;
    bn_identify_bytes(s.buf, s.n > 65536 ? 65536 : s.n, s.n < CHUNK ? s.n : 0, &in);
    part = free_name(parent, stem, L".unpack.part");
    BOOL tar = in.ext && !wcscmp(in.ext, L".tar");
    if (tar) {
        if (!CreateDirectoryW(part, NULL)) { r = winfail(j, GetLastError(), L"A folder could not be created here.", parent); goto done; }
        made = 2;
        r = read_tar(&s, part, zone, zn);
    } else {
        HANDLE f = CreateFileW(part, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) { r = winfail(j, GetLastError(), L"A file could not be created here.", parent); goto done; }
        made = 1;
        while (!r && s.n) { r = src_take(&s, NULL, f, s.n); if (!r) r = src_fill(&s); }
        CloseHandle(f);
        if (!r) { write_zone(part, zone, zn); j->files = 1; }
    }
    if (r) goto done;
    *final = free_name(parent, stem, tar ? L"" : in.ext ? in.ext : in.kind == BK_BNIT || in.kind == BK_BNIT_LOCKED ? L".bin" : L".dat");
    if (!move_retry(part, *final, 0)) { r = winfail(j, GetLastError(), L"The result could not be given its name.", *final); free(*final); *final = NULL; goto done; }
    made = 0;
done:
    if (s.h != INVALID_HANDLE_VALUE) CloseHandle(s.h);
    if (made == 2) remove_tree(part); else if (made) DeleteFileW(part);
    if (s.buf) { SecureZeroMemory(s.buf, CHUNK); free(s.buf); }
    free(s.gz); free(stem); free(part);
    if (r) j->files = j->dirs = j->skipped = 0;
    return r;
}

/* The archive could not be unpacked, so the user gets the archive itself, and the reason. */
static void keep_archive(BnJob *j)
{
    _snwprintf_s(j->note, _countof(j->note), _TRUNCATE, L"BNIT could not unpack the archive inside, so it saved the archive itself. The reason: %.350ls", j->err);
    j->err[0] = 0;
}

static DWORD CALLBACK copy_tick(LARGE_INTEGER total, LARGE_INTEGER done, LARGE_INTEGER a, LARGE_INTEGER b, DWORD c, DWORD d, HANDLE e, HANDLE f, LPVOID ctx)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f;
    BnJob *j = ctx;
    tick(j, BN_OPENING, (uint64_t)done.QuadPart, (uint64_t)total.QuadPart);
    return InterlockedCompareExchange(&j->cancel, 0, 0) ? PROGRESS_CANCEL : PROGRESS_CONTINUE;
}

BnResult bn_open_other(BnJob *j, const wchar_t *binname, const wchar_t *parentname, const wchar_t *pass, wchar_t *madep, size_t cch)
{
    BnInfo in; BnResult r = BN_OK; uint8_t zone[2048]; DWORD got; LARGE_INTEGER z = { 0 };
    wchar_t *bin = bn_fullpath(binname), *parent = bn_fullpath(parentname), *stem = stem_of(bin), *part = NULL, *final = NULL;
    HANDLE h = INVALID_HANDLE_VALUE, o = INVALID_HANDLE_VALUE; uint8_t *b = NULL; BOOL made = FALSE; Gcm g = { 0 };
    const wchar_t *ext = L"", *what = NULL; BOOL checked = FALSE, kept = FALSE;
    DWORD zn = read_zone(bin, zone, sizeof zone);
    j->files = j->dirs = j->skipped = 0; j->err[0] = j->note[0] = 0; if (cch) madep[0] = 0;
    if (!bn_identify(bin, &in, j->err, _countof(j->err))) { r = BN_ERR; goto done; }
    if (in.kind != BK_KNOWN && in.kind != BK_RAWCD && in.kind != BK_OPENSSL) { r = fail(j, BN_ERR, L"BNIT can't open this file. It is %ls.", in.what); goto done; }
    h = CreateFileW(bin, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE || !GetFileSizeEx(h, &z)) { r = winfail(j, GetLastError(), L"The .bin could not be read.", bin); goto done; }
    uint64_t size = (uint64_t)z.QuadPart, done = 0;
    if (!free_space_ok(parent, size)) { r = fail(j, BN_ERR, L"There is not enough free space on that drive."); goto done; }
    part = free_name(parent, stem, L".part"); ext = in.ext ? in.ext : L"";

    if (in.kind == BK_KNOWN) {
        if (is_archive(ext)) {
            r = unpack_archive(j, bin, parent, stem, zone, zn, &final, &checked);
            if (r == BN_OK) { if (cch) _snwprintf_s(madep, cch, _TRUNCATE, L"%ls", show(final)); goto done; }
            if (r == BN_CANCEL) goto done;
            keep_archive(j); r = BN_OK;
        }
        CloseHandle(h); h = INVALID_HANDLE_VALUE; made = TRUE;
        if (!CopyFileExW(bin, part, copy_tick, j, NULL, COPY_FILE_FAIL_IF_EXISTS)) {
            DWORD e = GetLastError();
            r = e == ERROR_REQUEST_ABORTED ? BN_CANCEL : winfail(j, e, L"The copy could not be made here. Choose another place.", parent);
            goto done;
        }
        goto name;
    }

    uint8_t key[32], iv[16]; ULONG kl = 32; int sure = 0;
    if (in.kind == BK_OPENSSL) {
        if (size < 32 || size % 16) { r = fail(j, BN_ERR, L"This OpenSSL file is damaged, or uses a method BNIT doesn't support. BNIT supports AES in CBC mode."); goto done; }
        if (!pass || !*pass) { r = fail(j, BN_BADPASS, L"This file is locked. Type its passphrase."); goto done; }
        sure = ossl_find(h, size, pass, key, &kl, iv);
        if (!sure) { r = fail(j, BN_BADPASS, L"That passphrase did not open it. Either it is not right, or the file uses a method BNIT doesn't support. BNIT supports AES in CBC mode with OpenSSL's usual settings."); goto done; }
        BOOL ok = aes_open(&g, BCRYPT_CHAIN_MODE_CBC, sizeof BCRYPT_CHAIN_MODE_CBC, key, kl);
        SecureZeroMemory(key, 32);
        if (!ok) { r = fail(j, BN_ERR, L"Windows could not start the decryption."); goto done; }
        done = 16;
    }
    z.QuadPart = (LONGLONG)done;
    ULONG step = in.kind == BK_RAWCD ? 2352 * 400 : CHUNK;
    b = malloc(step);
    if (!b) { r = fail(j, BN_ERR, L"There is not enough memory."); goto done; }
    if (!SetFilePointerEx(h, z, NULL, FILE_BEGIN)) { r = winfail(j, GetLastError(), L"The .bin could not be read.", bin); goto done; }
    o = CreateFileW(part, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (o == INVALID_HANDLE_VALUE) { r = winfail(j, GetLastError(), L"A file could not be created here. Choose another place.", parent); goto done; }
    made = TRUE;
    BOOL firstpart = TRUE, stop = FALSE;
    while (done < size && !stop) {
        if (InterlockedCompareExchange(&j->cancel, 0, 0)) { r = BN_CANCEL; goto done; }
        if (!read_upto(h, b, step, &got)) { r = winfail(j, GetLastError(), L"The .bin could not be read.", bin); goto done; }
        if (!got) { r = fail(j, BN_ERR, L"The .bin changed while it was being read. Try again."); goto done; }
        done += got;
        DWORD n = got;
        if (in.kind == BK_OPENSSL) {
            if (got % 16 || !cbc(&g, iv, b, got)) { r = damaged(j); goto done; }
            if (done == size) { int p = padding(b + got - 16); if (!p) { r = damaged(j); goto done; } n = got - (DWORD)p; }
            if (firstpart) { BnInfo x; bn_identify_bytes(b, n > 65536 ? 65536 : n, size - 16, &x); ext = x.ext ? x.ext : (x.kind == BK_BNIT || x.kind == BK_BNIT_LOCKED) ? L".bin" : L".dat"; what = x.what; }
        } else {
            n = 0;
            for (DWORD at = 0; at < got; at += 2352) {
                if (at + 2352 > got || memcmp(b + at, CDSYNC, 12)) { stop = TRUE; break; }
                memmove(b + n, b + at + (b[at + 15] == 2 ? 24 : 16), 2048); n += 2048;
            }
            if (stop) wcscpy_s(j->note, _countof(j->note), L"Only the data part of the disc was converted. Any music tracks after it were left out.");
        }
        firstpart = FALSE;
        if (!write_all(o, b, n)) { r = winfail(j, GetLastError(), L"The new file could not be written.", part); goto done; }
        tick(j, BN_OPENING, done, size);
    }
    CloseHandle(o); o = INVALID_HANDLE_VALUE;
    write_zone(part, zone, zn);
    if (in.kind == BK_OPENSSL && is_archive(ext)) {
        r = unpack_archive(j, part, parent, stem, zone, zn, &final, &checked);
        if (r == BN_OK) {
            /* made is still set, so the unlocked archive is removed below. */
            size_t k = wcslen(j->note);
            if (!checked) _snwprintf_s(j->note + k, _countof(j->note) - k, _TRUNCATE, L"%lsThis file carries no damage check, so look the result over before you rely on it.", k ? L"\n" : L"");
            if (cch) _snwprintf_s(madep, cch, _TRUNCATE, L"%ls", show(final));
            goto done;
        }
        if (r == BN_CANCEL) goto done;
        keep_archive(j); r = BN_OK; kept = TRUE;
    }
    if (in.kind == BK_OPENSSL && !kept && sure == 2 && ext[0] && what && wcscmp(ext, L".txt")) swprintf(j->note, _countof(j->note),
        L"BNIT removed the lock. Inside is %ls, so open it with the program you use for that. OpenSSL files carry no damage check, so look the result over before you rely on it.", what);
    else if (in.kind == BK_OPENSSL && !kept) wcscpy_s(j->note, _countof(j->note), sure == 2
        ? L"OpenSSL files carry no damage check, so look the result over before you rely on it."
        : L"BNIT could not confirm the result. If it looks like nonsense, the passphrase was probably wrong.");
name:
    final = free_name(parent, stem, ext);
    if (!move_retry(part, final, 0)) { r = winfail(j, GetLastError(), L"The new file could not be given its name.", final); goto done; }
    made = FALSE; j->files = 1;
    if (cch) _snwprintf_s(madep, cch, _TRUNCATE, L"%ls", show(final));
done:
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (o != INVALID_HANDLE_VALUE) CloseHandle(o);
    gcm_close(&g);
    if (made) DeleteFileW(part);
    if (b) { SecureZeroMemory(b, in.kind == BK_RAWCD ? 2352 * 400 : CHUNK); free(b); }
    free(bin); free(parent); free(stem); free(part); free(final);
    return r;
}
