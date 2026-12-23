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
/* The validators whose verdicts count, each with the policy it applied: version 1
 * verified x86_64 programs, version 2 also verifies arm64 programs. */
struct AppleValidator { const char *policyHash, *validatorHash; };
inline constexpr AppleValidator approvedAppleValidators[] = {
    {"71dbe4d4a1327749342c6d898c61b02e2c5419e0c6ff074d2dd8d16df4430f79",
     "75f2eb56f89cfce4291f8a2f035dd0d5b21e1e122d4444c998b59c32bbe2a2e9"},
    {"e4a7954853773900c2f276e2257a760ddbe09f877a458db787620d4e6649c47d",
     "837484c5fdc6c970a675c354a95d0d82fc0b7214351cb1414f9b9e14b45683c5"},
};
inline bool approvedAppleValidator(const ApplePlatformProof& proof) {
    for (const auto& known : approvedAppleValidators)
        if (!std::strcmp(proof.cryptoPolicyHash, known.policyHash) &&
                !std::strcmp(proof.validatorHash, known.validatorHash)) return true;
    return false;
}
inline bool productionApplePlatformStatus(const ApplePlatformProof& proof, bool actualMainCurrent,
        uint32_t& result) {
    if (!actualMainCurrent || proof.signer != AppleSignerClass::ProductionSoftwareSigning ||
            !proof.productionMarker || !proof.codeSigningEKU || !proof.chainConstraints ||
            !proof.cmsAndAgility || !proof.pageAndSpecialSlots ||
            std::strcmp(proof.rootHash, "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024") ||
            !approvedAppleValidator(proof)) return false;
    result = 0x20000000U | 0x04000000U;
    return true;
}
}
#endif
