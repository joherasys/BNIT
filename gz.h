/* Reads .gz data a piece at a time. The end-of-file checks (CRC-32 and length) are always made. */
#ifndef BNIT_GZ_H
#define BNIT_GZ_H
#include <stdint.h>
#include <stddef.h>

/* Returns bytes read, 0 at the end, or -1 to stop. */
typedef int (*GzRead)(void *ctx, uint8_t *b, uint32_t cap);
typedef struct Gz Gz;

Gz *gz_new(GzRead rd, void *ctx);               /* NULL: no memory. free() it */
/* Fills out unless the data ends first. 0 at the end, -1 damaged, -2 the reader stopped. */
int gz_read(Gz *z, uint8_t *out, uint32_t cap);
#endif
