/* XNU mach_loader.c:1704-1720: main executable LC_BUILD_VERSION.
 * Parse only bounded original descriptor bytes; no process-name defaults. */
#ifndef XSIM_PROC_PLATFORM_HPP
#define XSIM_PROC_PLATFORM_HPP
#include "main_executable.hpp"
#include <cstdint>
#include <cstring>
#include <vector>
namespace Xsim {
inline bool mainPlatform(const std::vector<unsigned char>& bytes, uint32_t& platform) {
    auto word = [&](size_t at) { uint32_t v; std::memcpy(&v, bytes.data()+at,4); return v; };
    if (bytes.size()<32 || word(0)!=0xfeedfacf || word(12)!=2) return false;
    const uint32_t count=word(16), length=word(20);
    if (length>bytes.size()-32 || count>length/8) return false;
    size_t at=32, end=32+length; bool found=false; uint32_t result=0;
    for(uint32_t i=0;i<count;++i) {
        if(end-at<8) return false;
        uint32_t cmd=word(at), size=word(at+4);
        if(size<8 || size>end-at || size%4) return false;
        if(cmd==0x32) {
            if(found || size<24 || word(at+20)>(size-24)/8) return false;
            result=word(at+8); found=true;
        } else if(cmd==0x24 || cmd==0x25 || cmd==0x2f || cmd==0x30) {
            // Legacy minimum-version commands: the device platforms, but on x86_64
            // the simulator platforms (load_version()).
            const bool simulator=word(4)==kMachCpuX86_64;
            if(found || size!=16 || (!simulator && word(4)!=kMachCpuArm64)) return false;
            result=cmd==0x24?1:cmd==0x25?(simulator?7:2):cmd==0x2f?(simulator?8:3):(simulator?9:4); found=true;
        }
        at+=size;
    }
    if(at!=end || !found || !result) return false;
    platform=result; return true;
}
}
#endif
