/* Linux may-permissions and inheritance for the narrow remap backend. */
#include <fstream>
#include <sstream>
#include <string>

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
            std::istringstream words(line.substr(8));
            std::string word;
            bool shared = false, nofork = false;
            maximum = 0;
            while (words >> word) {
                if (word == "mr") maximum |= 1;
                if (word == "mw") maximum |= 2;
                if (word == "me") maximum |= 4;
                if (word == "sh") shared = true;
                if (word == "dc") nofork = true;
                if (word == "io" || word == "pf" || word == "ht") return false;
            }
            inheritance = nofork ? 2 : (shared ? 0 : 1);
            return true;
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
