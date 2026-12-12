#pragma once
#include <cstdlib>
#include <cstring>

namespace Xsim {
inline bool frameTraceEnabled() {
    static const bool enabled=[] {
        const char* value=std::getenv("XSIM_FRAME_TRACE");
        return value && std::strcmp(value,"1")==0;
    }();
    return enabled;
}
}
