/* BNIT engine: packing, opening and identifying .bin files. No window code here. */
#ifndef BNIT_CORE_H
#define BNIT_CORE_H
#include <windows.h>
#include <stdint.h>

#define BN_MIN_PASS 10
#define BN_MAX_PASS 256

typedef enum { BN_OK, BN_CANCEL, BN_ERR, BN_BADPASS, BN_DAMAGED } BnResult;
typedef enum { BN_READING, BN_CHECKING, BN_OPENING, BN_UNPACKING } BnPhase;

typedef struct BnJob {
    volatile LONG cancel;                       /* set to 1 from any thread to stop */
    void (*progress)(void *ctx, BnPhase phase, uint64_t done, uint64_t total);
    void *ctx;
    wchar_t err[1200];                          /* plain-language reason when not BN_OK */
    wchar_t note[600];                          /* something worth telling the user on success */
    uint64_t files, dirs, skipped;
} BnJob;

typedef enum {
    BK_BNIT, BK_BNIT_LOCKED, BK_BNIT_NEWER,
    BK_KNOWN,        /* a known type: can be copied with its real ending */
    BK_RAWCD,        /* raw CD image: can be turned into .iso */
    BK_OPENSSL,      /* "openssl enc" file: can be unlocked with a passphrase */
    BK_INFO          /* can only be described */
} BnKind;

typedef struct { BnKind kind; const wchar_t *what; const wchar_t *ext; } BnInfo;

/* Packs items into one new .bin, reads it back to check it, then gives it its name. pass may be NULL. */
BnResult bn_pack(BnJob *j, wchar_t *const *items, int n, const wchar_t *out, const wchar_t *pass, BOOL replace);

/* Opens a BNIT .bin into a brand-new folder inside parent. Nothing is ever overwritten. */
BnResult bn_unpack(BnJob *j, const wchar_t *bin, const wchar_t *parent, const wchar_t *pass, wchar_t *made, size_t cch);

/* Opens any other supported .bin into a brand-new file inside parent.
   A .gz, .tar or .tar.gz, locked with OpenSSL or not, is unpacked into a brand-new folder. */
BnResult bn_open_other(BnJob *j, const wchar_t *bin, const wchar_t *parent, const wchar_t *pass, wchar_t *made, size_t cch);

BOOL bn_identify(const wchar_t *path, BnInfo *info, wchar_t *err, size_t cch);
void bn_identify_bytes(const uint8_t *p, size_t n, uint64_t size, BnInfo *info);
BOOL bn_safe_path(const wchar_t *rel);          /* rel uses '/' between names */
wchar_t *bn_fullpath(const wchar_t *path);      /* absolute, long-path form; free() it */
#endif
