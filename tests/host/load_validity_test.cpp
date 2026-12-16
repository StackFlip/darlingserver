#include "lsd_load_validity.hpp"
#include "springboard_load_validity.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <string>

static void setPath(const char* name, const char* value) {
	if (value ? setenv(name, value, 1) : unsetenv(name)) {
		std::perror(name);
		std::exit(1);
	}
}

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	const char* dir = argv[1];
	setPath("XSIM_LSD_VALIDATION_DIRECTORY", dir);
	setPath("XSIM_LSD_RUNTIME_ROOT", dir);

	int failures = 0;
	auto check = [&](const char* name, auto verify) {
		auto run = [&](const char* toolchain, const char* cert, int expected) {
			setPath(name, toolchain);
			setPath("XSIM_APPLE_ROOT_CERT", cert);
			std::string output;
			int result = verify(-1, getpid(), 1, output);
			if (result != expected || !output.empty()) {
				std::fprintf(stderr, "%s=%s XSIM_APPLE_ROOT_CERT=%s: got %d, expected %d, output=%s\n",
					name, toolchain ? toolchain : "(unset)", cert ? cert : "(unset)", result, expected, output.c_str());
				++failures;
			}
		};
		run(nullptr, dir, ENOTSUP);
		run("relative", dir, ENOTSUP);
		run(dir, nullptr, ENOTSUP);
		run(dir, "relative", ENOTSUP);
		// With both paths absolute, the missing snapshot.json must be reached.
		run(dir, dir, ENOENT);
	};
	check("XSIM_LSD_VALIDATION_TOOLCHAIN", Xsim::verifyLsdLoad);
	check("XSIM_SPRINGBOARD_VALIDATION_TOOLCHAIN", Xsim::verifySpringBoardLoad);
	return failures != 0;
}
