/* The programs that may get the platform status: an approved offline verdict for one
 * slice of one file, and the evidence behind it. A universal program has a record for
 * each slice, because each slice has its own signature.
 */
#ifndef XSIM_APPROVED_STARTUP_MAIN_HPP
#define XSIM_APPROVED_STARTUP_MAIN_HPP
#include "main_image_join.hpp"
#include "production_apple_policy.hpp"
#include <cstddef>
#include <cstdint>
namespace Xsim {
struct ApprovedStartupMain {
    const ApprovedMainVerdict& main;
    const ApplePlatformProof& proof;
};
/* The record for these bytes of a file, by size and position only. The caller still
 * compares the contents (inspectMainImage). */
template <size_t N>
inline const ApprovedStartupMain* approvedStartupMainFor(const ApprovedStartupMain (&list)[N],
        uint64_t fileSize, uint64_t offset, uint64_t size) {
    if (!fileSize || !size) return nullptr;
    for (const auto& entry : list)
        if (entry.main.fileSize == fileSize && entry.main.offset == offset && entry.main.size == size) return &entry;
    return nullptr;
}
}
#endif
