/* darling-apple-production-platform-v1. Explicit compatibility policy,
 * not proprietary AMFI equivalence. Only server-approved cryptographic proof
 * and actual CURRENT main association can yield SIGNED|PLATFORM. Never VALID,
 * enforcement, entitlement validation or a filename/runtime membership grant.
 */
#ifndef XSIM_PRODUCTION_APPLE_POLICY_HPP
#define XSIM_PRODUCTION_APPLE_POLICY_HPP
#include <cstdint>
#include <cstring>
namespace Xsim {
enum class AppleSignerClass { Unknown, ProductionSoftwareSigning };
struct ApplePlatformProof {
    AppleSignerClass signer = AppleSignerClass::Unknown;
    const char *rootHash = "", *cryptoPolicyHash = "", *validatorHash = "";
    bool productionMarker = false, codeSigningEKU = false, chainConstraints = false;
    bool cmsAndAgility = false, pageAndSpecialSlots = false;
};
inline bool productionApplePlatformStatus(const ApplePlatformProof& proof, bool actualMainCurrent,
        uint32_t& result) {
    if (!actualMainCurrent || proof.signer != AppleSignerClass::ProductionSoftwareSigning ||
            !proof.productionMarker || !proof.codeSigningEKU || !proof.chainConstraints ||
            !proof.cmsAndAgility || !proof.pageAndSpecialSlots ||
            std::strcmp(proof.rootHash, "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024") ||
            std::strcmp(proof.cryptoPolicyHash, "71dbe4d4a1327749342c6d898c61b02e2c5419e0c6ff074d2dd8d16df4430f79") ||
            std::strcmp(proof.validatorHash, "75f2eb56f89cfce4291f8a2f035dd0d5b21e1e122d4444c998b59c32bbe2a2e9")) return false;
    result = 0x20000000U | 0x04000000U;
    return true;
}
}
#endif
