/* Which Mach-O headers are a process's main executable. A 64-bit process runs
 * an x86_64 or an arm64 program: the server's own architecture, or the one that
 * mldr translates. */
#ifndef XSIM_MAIN_EXECUTABLE_HPP
#define XSIM_MAIN_EXECUTABLE_HPP
#include <cstdint>
namespace Xsim {
constexpr uint32_t kMachMagic64 = 0xfeedfacf, kMachExecute = 2;
constexpr uint32_t kMachCpuX86_64 = 0x01000007, kMachCpuArm64 = 0x0100000c;
inline bool isMainExecutable(uint32_t magic, uint32_t cpu, uint32_t type) {
    return magic == kMachMagic64 && (cpu == kMachCpuX86_64 || cpu == kMachCpuArm64) && type == kMachExecute;
}
}
#endif
