#ifndef _DARLINGSERVER_LINUX_CREDENTIALS_HPP_
#define _DARLINGSERVER_LINUX_CREDENTIALS_HPP_

#include <xsim-credentials.h>
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <string_view>

namespace Xsim {

// Reads the next whitespace-separated number of `line` and removes it.
// Returns false at the end of the line; anything but a number sets `valid` to false.
inline bool nextCredentialId(std::string_view& line, uint32_t& id, bool& valid)
{
	constexpr std::string_view blank = " \t\r";
	line.remove_prefix(std::min(line.find_first_not_of(blank), line.size()));
	if (line.empty())
		return false;
	const auto token = line.substr(0, line.find_first_of(blank));
	const auto [end, error] = std::from_chars(token.data(), token.data() + token.size(), id);
	valid = error == std::errc() && end == token.data() + token.size();
	line.remove_prefix(token.size());
	return valid;
}

// Fills `out` with the identity in the text of /proc/<pid>/status.
//
// XNU's group list starts with the effective GID. The kernel under us grants file access by the
// Linux supplementary groups, so they are the rest of the list. The list stays unknown (ngroups 0)
// when it does not fit in XSIM_NGROUPS. Who is a member according to memberd is not known either way.
inline bool parseLinuxCredentials(std::string_view status, struct xsim_credentials& out)
{
	struct xsim_credentials parsed{};
	bool haveUid = false, haveGid = false, valid = true;
	std::string_view groups;
	while (!status.empty()) {
		const auto line = status.substr(0, status.find('\n'));
		status.remove_prefix(std::min(line.size() + 1, status.size()));
		const auto name = line.substr(0, line.find(':'));
		if (name.size() == line.size())
			continue;
		auto values = line.substr(name.size() + 1);
		if (name == "Uid" || name == "Gid") {
			auto* ids = name == "Uid" ? parsed.uid : parsed.gid;
			for (int i = 0; i < 3; ++i)
				if (!nextCredentialId(values, ids[i], valid))
					return false;
			(name == "Uid" ? haveUid : haveGid) = true;
		} else if (name == "Groups") {
			groups = values;
		}
	}
	if (!haveUid || !haveGid)
		return false;

	parsed.groups[parsed.ngroups++] = parsed.gid[XSIM_EFFECTIVE_ID];
	uint32_t group = 0;
	while (nextCredentialId(groups, group, valid)) {
		auto* const end = parsed.groups + parsed.ngroups;
		if (std::find(parsed.groups, end, group) != end)
			continue;
		if (parsed.ngroups == XSIM_NGROUPS) {
			std::fill_n(parsed.groups, XSIM_NGROUPS, 0);
			parsed.ngroups = 0;
			break;
		}
		parsed.groups[parsed.ngroups++] = group;
	}
	if (!valid)
		return false;
	parsed.group_origin = XSIM_GROUPS_AT_ENTRY;
	parsed.gmuid = XSIM_KAUTH_UID_NONE;
	out = parsed;
	return true;
}

} // namespace Xsim

#endif // _DARLINGSERVER_LINUX_CREDENTIALS_HPP_
