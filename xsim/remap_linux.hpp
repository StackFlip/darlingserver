/* Linux may-permissions and inheritance for the narrow remap backend. */
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <memory>
#include <new>
#include <sstream>
#include <string>
#include <unistd.h>

static bool xsim_remap_parse_vmflags(const char* p, size_t len, int& maximum, int& inheritance)
{
    bool shared = false, nofork = false;
    maximum = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && (p[i] == ' ' || p[i] == '\t')) ++i;
        if (i >= len) break;
        size_t s = i;
        while (i < len && p[i] != ' ' && p[i] != '\t' && p[i] != '\r') ++i;
        size_t wlen = i - s;
        if (wlen == 2) {
            char a = p[s], b = p[s + 1];
            if (a == 'm') {
                if (b == 'r') maximum |= 1;
                else if (b == 'w') maximum |= 2;
                else if (b == 'e') maximum |= 4;
            } else if (a == 's' && b == 'h') {
                shared = true;
            } else if (a == 'd' && b == 'c') {
                nofork = true;
            } else if ((a == 'i' && b == 'o') || (a == 'p' && b == 'f') || (a == 'h' && b == 't')) {
                return false;
            }
        }
    }
    inheritance = nofork ? 2 : (shared ? 0 : 1);
    return true;
}

static bool xsim_remap_smaps_pid(pid_t pid, uintptr_t address, int& maximum, int& inheritance)
{
    if (pid <= 0) return false;
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%ld/smaps", static_cast<long>(pid));
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    constexpr size_t kBufSize = 16384;
    std::unique_ptr<char[]> buf(new (std::nothrow) char[kBufSize]);
    if (!buf) {
        ::close(fd);
        return false;
    }
    size_t carry = 0;
    bool selected = false;
    bool found = false;
    for (;;) {
        ssize_t n = ::read(fd, buf.get() + carry, kBufSize - 1 - carry);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        size_t total = carry + static_cast<size_t>(n);
        buf[total] = '\0';
        size_t lineStart = 0;
        while (lineStart < total) {
            const char* nl = static_cast<const char*>(std::memchr(buf.get() + lineStart, '\n', total - lineStart));
            if (!nl && n > 0) break;
            size_t lineLen = nl ? static_cast<size_t>(nl - (buf.get() + lineStart)) : (total - lineStart);
            const char* line = buf.get() + lineStart;
            lineStart += lineLen + (nl ? 1 : 0);
            if (lineLen == 0) continue;

            if ((line[0] >= '0' && line[0] <= '9') || (line[0] >= 'a' && line[0] <= 'f')) {
                char* dash = nullptr;
                unsigned long start = std::strtoul(line, &dash, 16);
                if (dash != line && static_cast<size_t>(dash - line) < lineLen && *dash == '-') {
                    char* afterEnd = nullptr;
                    unsigned long end = std::strtoul(dash + 1, &afterEnd, 16);
                    if (afterEnd != dash + 1 && static_cast<size_t>(afterEnd - line) < lineLen && *afterEnd == ' ') {
                        if (selected || start > address) {
                            ::close(fd);
                            return false;
                        }
                        selected = (start <= address && address < end);
                        continue;
                    }
                }
            }
            if (selected && lineLen >= 8 && std::memcmp(line, "VmFlags:", 8) == 0) {
                found = xsim_remap_parse_vmflags(line + 8, lineLen - 8, maximum, inheritance);
                ::close(fd);
                return found;
            }
        }
        if (n == 0) break;
        carry = total - lineStart;
        if (carry >= kBufSize - 1) {
            // Line exceeds 16 KiB; bail out safely.
            break;
        }
        if (carry > 0) {
            std::memmove(buf.get(), buf.get() + lineStart, carry);
        }
    }
    ::close(fd);
    return found;
}

static bool xsim_remap_smaps(std::istream& stream, uintptr_t address,
                            int& maximum, int& inheritance)
{
    std::string line;
    bool selected = false;
    while (std::getline(stream, line)) {
        unsigned long start, end;
        if (sscanf(line.c_str(), "%lx-%lx", &start, &end) == 2) {
            if (selected) return false;
            selected = start <= address && address < end;
        } else if (selected && line.rfind("VmFlags:", 0) == 0) {
            return xsim_remap_parse_vmflags(line.data() + 8, line.size() - 8, maximum, inheritance);
        }
    }
    return false;
}

static int xsim_remap_errno(int error)
{
    switch (error) {
        case EEXIST: case ENOMEM: return 3; /* KERN_NO_SPACE */
        case EACCES: case EPERM: return 2; /* KERN_PROTECTION_FAILURE */
        case EFAULT: return 1;
        case EINVAL: return 4;
        case ENOSYS: case EOPNOTSUPP: return 46;
        default: return 5;
    }
}
