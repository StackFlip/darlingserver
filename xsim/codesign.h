#ifndef XSIM_CODESIGN_H
#define XSIM_CODESIGN_H

#include <stddef.h>
#include <stdint.h>

/* Return a byte count or a negative Darwin errno. */
typedef long (*xsim_read_at)(void *context, void *buffer, int length, int64_t offset);

struct xsim_file_signature {
    int64_t file_start;
    uintptr_t blob_start;
    size_t blob_size;
};

struct xsim_signature_info {
    uint64_t end_offset;
    uint8_t cdhash[20];
    uint8_t hash_type;
};

/* PAGE_SHIFT of the XNU kernel a process sees. A CodeDirectory may hash pages of 4 KiB up to that size. */
enum { XSIM_PAGE_SHIFT_X86_64 = 12, XSIM_PAGE_SHIFT_ARM64 = 14 };

/* XNU's blob-validation stage, with bounded reads of the signature only.
 * Includes CodeDirectory hashing and auxiliary signed-blob checks, but NOT
 * AMFI certificate/platform trust or page-in code-page hash enforcement.
 * Inputs must be immutable during a call. Outputs change only on success.
 */
long xsim_validate_file_signature(xsim_read_at read_at, void *context,
                                  const struct xsim_file_signature *signature, unsigned page_shift,
                                  struct xsim_signature_info *info);

/* F_ADDFILESIGS_RETURN-style output: replace file_start with the selected
 * CodeDirectory's 32-bit codeLimit rounded up to its hash-page size.
 */
long xsim_register_file_signature(xsim_read_at read_at, void *context,
                                  struct xsim_file_signature *signature, unsigned page_shift);

#endif
