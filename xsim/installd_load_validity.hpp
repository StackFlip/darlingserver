/* Installd joins the same bounded at-load validation used by lsd.
 * Pins come from the CMS-authenticated original CodeDirectory; no platform,
 * enforcement, entitlement, revocation or ongoing-integrity claim is added.
 */
#ifndef XSIM_INSTALLD_LOAD_VALIDITY_HPP
#define XSIM_INSTALLD_LOAD_VALIDITY_HPP
#include "lsd_load_validity.hpp"
namespace Xsim {
inline const ApprovedMainVerdict approvedInstalldLoadMain{"44d3f25b6baef29a2de381a36d1dde6781c4d4752aa694e68b8d5736a369863c","4a7318f49fdd121106dc29623095e25a501fd1fd4e19ba55a4d1cc4fd1e7d140","5216dc3a7130f0e3522999940d17825f4ee1e8fbbfaf0aad54c4b5b5257212a4","7d7e4c4950af227d2d9e5b7e43e7d16d6b94adde480cf2d423469f3a4e0995c0","16effeae79cd5e2e40cc2e40a87c7a7ebdbd66696037275459e188a8232dcaec",1393408,16384,716592};
constexpr char installdIdentifier[] = "com.apple.installd";
constexpr unsigned char installdCdhash[20] = {0x8a,0x14,0x32,0xf4,0x31,0x76,0x33,0xd7,0x06,0x2a,0xf0,0xb4,0xc1,0xa4,0x9f,0x04,0x1c,0xbf,0x36,0xf1};
inline int installdCdhashBytes(bool valid, uint64_t size, std::vector<unsigned char>& bytes) {
    bytes.clear();
    if (size != 20) return 22;
    if (!valid) return 45;
    bytes.assign(installdCdhash, installdCdhash + sizeof(installdCdhash));
    return 0;
}
}
#endif
