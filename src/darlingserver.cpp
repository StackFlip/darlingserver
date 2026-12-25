/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE 1
#include <stdio.h>
#include <unistd.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <errno.h>
#include <string.h>
#include <stdbool.h>
#include <sys/prctl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <pwd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <iostream>
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/signal.h>
#include <sys/socket.h>
#include <filesystem>
#include <thread>

#include <darling-config.h>

#include <darlingserver/server.hpp>
#include <darlingserver/config.hpp>
#include "signature_catalog.hpp"

#ifndef DARLINGSERVER_INIT_PROCESS
	#define DARLINGSERVER_INIT_PROCESS "/sbin/launchd"
#endif

#ifndef DARLINGSERVER_XDG_USER_DIR_CMD
	#define DARLINGSERVER_XDG_USER_DIR_CMD "xdg-user-dir"
#endif

#if DSERVER_ASAN
	#include <sanitizer/lsan_interface.h>
#endif

// TODO: most of the code here was ported over from startup/darling.c; we should C++-ify it.

void fixPermissionsRecursive(const char* path, uid_t originalUID, gid_t originalGID)
{
	DIR* dir;
	struct dirent* ent;

	if (chown(path, originalUID, originalGID) == -1)
		fprintf(stderr, "Cannot chown %s: %s\n", path, strerror(errno));

	dir = opendir(path);
	if (!dir)
		return;

	while ((ent = readdir(dir)) != NULL)
	{
		if (ent->d_type == DT_DIR)
		{
			char* subdir;

			if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
				continue;

			subdir = (char*) malloc(strlen(path) + 2 + strlen(ent->d_name));
			sprintf(subdir, "%s/%s", path, ent->d_name);

			fixPermissionsRecursive(subdir, originalUID, originalGID);

			free(subdir);
		}
	}

	closedir(dir);
}

static void loadXdgUserDirs(const char* home, const char* keys[][2], size_t count, char outDirs[][4096], bool hasDir[])
{
	for (size_t i = 0; i < count; ++i) {
		if (strcmp(keys[i][0], "DESKTOP") == 0) {
			snprintf(outDirs[i], 4096, "%s/Desktop", home);
		} else {
			snprintf(outDirs[i], 4096, "%s", home);
		}
		hasDir[i] = true;
	}

	char cfgPath[4096];
	const char* cfgHome = getenv("XDG_CONFIG_HOME");
	if (cfgHome && cfgHome[0]) {
		snprintf(cfgPath, sizeof(cfgPath), "%s/user-dirs.dirs", cfgHome);
	} else {
		snprintf(cfgPath, sizeof(cfgPath), "%s/.config/user-dirs.dirs", home);
	}

	FILE* f = fopen(cfgPath, "r");
	if (!f) {
		return;
	}

	char line[4096];
	while (fgets(line, sizeof(line), f)) {
		char* p = line;
		while (*p == ' ' || *p == '\t') ++p;
		if (*p == '#' || *p == '\0' || *p == '\n') continue;
		if (strncmp(p, "XDG_", 4) != 0) continue;
		p += 4;
		for (size_t i = 0; i < count; ++i) {
			size_t klen = strlen(keys[i][0]);
			if (strncmp(p, keys[i][0], klen) != 0 || strncmp(p + klen, "_DIR=", 5) != 0) {
				continue;
			}
			char* val = p + klen + 5;
			size_t vlen = strlen(val);
			while (vlen > 0 && (val[vlen - 1] == '\n' || val[vlen - 1] == '\r' || val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
				val[--vlen] = '\0';
			}
			if (vlen >= 2 && ((val[0] == '"' && val[vlen - 1] == '"') || (val[0] == '\'' && val[vlen - 1] == '\''))) {
				val[vlen - 1] = '\0';
				val++;
				vlen -= 2;
			}
			if (strncmp(val, "$HOME/", 6) == 0) {
				snprintf(outDirs[i], 4096, "%s/%s", home, val + 6);
			} else if (strcmp(val, "$HOME") == 0) {
				snprintf(outDirs[i], 4096, "%s", home);
			} else if (strncmp(val, "${HOME}/", 8) == 0) {
				snprintf(outDirs[i], 4096, "%s/%s", home, val + 8);
			} else if (strcmp(val, "${HOME}") == 0) {
				snprintf(outDirs[i], 4096, "%s", home);
			} else if (vlen > 0) {
				snprintf(outDirs[i], 4096, "%s", val);
			} else {
				hasDir[i] = false;
			}
			break;
		}
	}
	fclose(f);
}

void setupUserHome(const char* prefix, uid_t originalUID)
{
	char buf[4096], buf2[4096];

	snprintf(buf, sizeof(buf), "%s/Users", prefix);

	// Remove the old /Users symlink that may exist
	unlink(buf);

	// mkdir /Users
	mkdir(buf, 0777);

	// mkdir /Users/Shared
	strcat(buf, "/Shared");
	mkdir(buf, 0777);

	const char* home = getenv("HOME");

	const char* login = NULL;
	struct passwd* pw = getpwuid(originalUID);

	if (pw != NULL)
		login = pw->pw_name;

	if (!login)
		login = getlogin();

	if (!login)
	{
		fprintf(stderr, "Cannot determine your user name\n");
		exit(1);
	}
	if (!home)
	{
		fprintf(stderr, "Cannot determine your home directory\n");
		exit(1);
	}

	snprintf(buf, sizeof(buf), "%s/Users/%s", prefix, login);

	// mkdir /Users/$LOGIN
	mkdir(buf, 0755);

	snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", home);

	strcat(buf, "/LinuxHome");
	unlink(buf);

	// symlink /Users/$LOGIN/LinuxHome -> $HOME
	symlink(buf2, buf);

	static const char* xdgmap[][2] = {
		{ "DESKTOP", "Desktop" },
		{ "DOWNLOAD", "Downloads" },
		{ "PUBLICSHARE", "Public" },
		{ "DOCUMENTS", "Documents" },
		{ "MUSIC", "Music" },
		{ "PICTURES", "Pictures" },
		{ "VIDEOS", "Movies" },
	};
	static constexpr size_t kXdgCount = sizeof(xdgmap) / sizeof(xdgmap[0]);
	char resolvedDirs[kXdgCount][4096];
	bool hasDirs[kXdgCount]{};
	loadXdgUserDirs(home, xdgmap, kXdgCount, resolvedDirs, hasDirs);

	for (size_t i = 0; i < kXdgCount; i++)
	{
		if (!hasDirs[i])
			continue;

		snprintf(buf2, sizeof(buf2), "/Volumes/SystemRoot%s", resolvedDirs[i]);
		snprintf(buf, sizeof(buf), "%s/Users/%s/%s", prefix, login, xdgmap[i][1]);

		unlink(buf);
		symlink(buf2, buf);
	}
}

void setupCoredumpPattern(void)
{
	FILE* f = fopen("/proc/sys/kernel/core_pattern", "w");
	if (f != NULL)
	{
		// This is how macOS saves core dumps
		fputs("/cores/core.%p\n", f);
		fclose(f);
	}
}

static void wipeDir(const char* dirpath)
{
	char path[4096];
	struct dirent* ent;
	DIR* dir = opendir(dirpath);

	if (!dir)
		return;

	while ((ent = readdir(dir)) != NULL)
	{
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;

		snprintf(path, sizeof(path), "%s/%s", dirpath, ent->d_name);

		if (ent->d_type == DT_DIR)
		{
			wipeDir(path);
			rmdir(path);
		}
		else
			unlink(path);
	}

	closedir(dir);
}

void darlingPreInit(const char* prefix)
{
	// TODO: Run /usr/libexec/makewhatis
	// Only /var/run is runtime state. On Darwin /var/tmp is the persistent one of the two folders for
	// temporary files, and what a program leaves there must still be there after a restart.
	const char* dirs[] = {
		"/var/run"
	};

	char fullpath[4096];
	strcpy(fullpath, prefix);
	const size_t prefixLen = strlen(fullpath);

	for (size_t i = 0; i < sizeof(dirs)/sizeof(dirs[0]); i++)
	{
		fullpath[prefixLen] = 0;
		strcat(fullpath, dirs[i]);
		wipeDir(fullpath);
	}
}

static void detachStdio(void)
{
	int fd = open("/dev/null", O_RDWR);

	if (fd < 0)
		return;

	dup2(fd, STDIN_FILENO);
	dup2(fd, STDOUT_FILENO);
	dup2(fd, STDERR_FILENO);

	if (fd > STDERR_FILENO)
		close(fd);
}

void spawnLaunchd(const char* prefix)
{
	puts("Bootstrapping the container with launchd...");

	// putenv("KQUEUE_DEBUG=1");

	auto tmp = (std::string(prefix) + "/.darlingserver.sock");

	const char* initPath = getenv("DSERVER_INIT");

	if (!initPath) {
		initPath = DARLINGSERVER_INIT_PROCESS;
	}

	setenv("__mldr_DYLD_ROOT_PATH", LIBEXEC_PATH, 1);
	setenv("__mldr_sockpath", tmp.c_str(), 1);
	detachStdio();
	execl(DarlingServer::Config::defaultMldrPath.data(), "mldr!" LIBEXEC_PATH "/usr/libexec/darling/vchroot", "vchroot", prefix, initPath, NULL);

	fprintf(stderr, "Failed to exec launchd: %s\n", strerror(errno));
	abort();
}

static bool testEnvVar(const char* var_name) {
	const char* var = getenv(var_name);

	if (!var) {
		return false;
	}

	auto len = strlen(var);

	if (len > 0 && (var[0] == '1' || var[0] == 't' || var[0] == 'T')) {
		return true;
	}

	return false;
};

static bool isOnWsl1() {
	static bool initialized = false;
	static bool result = false;
	if (!initialized) {
		initialized = true;
		// All WSL systems have WSLENV set by default, while WSL_INTEROP is WSL2-specific.
		result = getenv("WSLENV") && !getenv("WSL_INTEROP");
	}

	return result;
}

static bool shouldUseOverlayFs() {
	bool shouldUse = true;
	bool explicitlySet = false;

	if (testEnvVar("DARLING_NOOVERLAYFS")) {
		shouldUse = false;
		explicitlySet = true;
	} else if (getenv("DARLING_NOOVERLAYFS")) {
		shouldUse = true;
		explicitlySet = true;
	}

	// https://github.com/microsoft/WSL/issues/8748
	// Microsoft is being dumb with its overlayfs implementation and they don't seem to be willing to be fix WSL1-related bugs.
	// We therefore have to enable this hack on WSL1.
	if (!explicitlySet && isOnWsl1()) {
		shouldUse = false;
	}

	return shouldUse;
}

static int compareTimespec(const timespec& a, const timespec& b) {
	if (a.tv_sec != b.tv_sec) {
		return (a.tv_sec > b.tv_sec) ? 1 : -1;
	} else if (a.tv_nsec != b.tv_nsec) {
		return (a.tv_nsec > b.tv_nsec) ? 1 : -1;
	} else {
		return 0;
	}
}

static void copyAndSetAttributes(std::string& fromPath, std::string& toPath) {
	struct stat fromStat, toStat;
	if (lstat(fromPath.c_str(), &fromStat) == -1) {
		fprintf(stderr, "Failed to stat file %s: %s\n", fromPath.c_str(), strerror(errno));
		abort();
	}
	bool destinationExists = true;
	bool updateAttributes = false;
	if (lstat(toPath.c_str(), &toStat) == -1) {
		if (errno != ENOENT) {
			fprintf(stderr, "Failed to stat file %s: %s\n", toPath.c_str(), strerror(errno));
			abort();
		}
		destinationExists = false;
	}

	if (S_ISDIR(fromStat.st_mode)) {
		if (destinationExists && !S_ISDIR(toStat.st_mode)) {
			return;
		} else {
			if (!destinationExists) {
				if (mkdir(toPath.c_str(), fromStat.st_mode & ALLPERMS) == -1) {
					fprintf(stderr, "Failed to create directory %s: %s\n", toPath.c_str(), strerror(errno));
					abort();
				}
				updateAttributes = true;
			}
			DIR* fromDir = opendir(fromPath.c_str());
			if (fromDir == NULL) {
				fprintf(stderr, "Failed to open directory %s: %s\n", fromPath.c_str(), strerror(errno));
				abort();
			}

			struct dirent* entry = NULL;
			while ((errno = 0) || ((entry = readdir(fromDir)) != NULL)) {
				if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
					continue;
				}

				size_t oldFromSize = fromPath.size();
				size_t oldToSize = toPath.size();

				fromPath.push_back('/');
				toPath.push_back('/');

				fromPath.append(entry->d_name);
				toPath.append(entry->d_name);

				copyAndSetAttributes(fromPath, toPath);

				fromPath.resize(oldFromSize);
				toPath.resize(oldToSize);
			}

			if (errno) {
				fprintf(stderr, "Failed to read directory %s: %s\n", fromPath.c_str(), strerror(errno));
				abort();
			}

			if (closedir(fromDir) == -1) {
				fprintf(stderr, "Failed to close directory %s: %s\n", fromPath.c_str(), strerror(errno));
			}
		}
	} else {
		if (destinationExists) {
			if ((fromStat.st_mode & S_IFMT) != (toStat.st_mode & S_IFMT)) {
				return;
			} else {
				int compareResult = compareTimespec(fromStat.st_mtim, toStat.st_mtim);
				// the lower file is older, don't touch the newer file.
				if (compareResult == -1) {
					return;
				// the lower file and the newer files should be the same.
				// we still update the attributes though, in case ownership or permission changes.
				} else if (compareResult == 0) {
					updateAttributes = true;
				} else if (compareResult == 1) {
					if (unlink(toPath.c_str()) == -1) {
						fprintf(stderr, "Failed to delete old destination file %s: %s\n", toPath.c_str(), strerror(errno));
						abort();
					}
					std::filesystem::copy(fromPath, toPath, std::filesystem::copy_options::copy_symlinks);
					updateAttributes = true;
				}
			}
		} else {
			std::filesystem::copy(fromPath, toPath, std::filesystem::copy_options::copy_symlinks);
			updateAttributes = true;
		}
	}

	if (updateAttributes) {
		struct timespec times[] = {
			fromStat.st_atim,
			fromStat.st_mtim
		};
		if (utimensat(-1, toPath.c_str(), times, AT_SYMLINK_NOFOLLOW) == -1) {
			fprintf(stderr, "Failed to set timestamp for %s: %s\n", toPath.c_str(), strerror(errno));
			abort();
    	}
		if (fchownat(-1, toPath.c_str(), fromStat.st_uid, fromStat.st_gid, AT_SYMLINK_NOFOLLOW) == -1) {
			fprintf(stderr, "Failed to set owner for %s: %s\n", toPath.c_str(), strerror(errno));
			abort();
		}
		// POSIX said that AT_SYMLINK_NOFOLLOW is acceptable for links, but on Linux all calls with AT_SYMLINK_NOFOLLOW fails with ENOTSUP.
		if (fchmodat(-1, toPath.c_str(), fromStat.st_mode & ALLPERMS, S_ISLNK(fromStat.st_mode) ? AT_SYMLINK_NOFOLLOW : 0) == -1) {
			if (!(S_ISLNK(fromStat.st_mode) && (errno == ENOTSUP))) {
				fprintf(stderr, "Failed to set permissions for %s: %s\n", toPath.c_str(), strerror(errno));
				abort();
			}
		}
	}
}

static void temp_drop_privileges(uid_t uid, gid_t gid) {
	// it's important to drop GID first, because non-root users can't change their GID
	if (setresgid(gid, gid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, 0) < 0) {
		fprintf(stderr, "Failed to temporarily drop user privileges\n");
		exit(1);
	}
};

// one byte over the socket pair between the server and launchd's process says "ready"
static bool sendReadyByte(int fd) {
	ssize_t ret;
	do {
		ret = write(fd, ".", 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1;
};

// false when the other side exited (or closed its end) without saying it is ready
static bool readReadyByte(int fd) {
	char byte;
	ssize_t ret;
	do {
		ret = read(fd, &byte, 1);
	} while (ret < 0 && errno == EINTR);
	return ret == 1;
};

// The core size limit launchd starts with, which every process of the container inherits. On macOS that is 0
// (XNU's DFLCSIZ) under a hard limit without a cap. Linux starts a crash handler that core_pattern names even
// with a limit of 0; only with 1 it starts none (do_coredump() in fs/coredump.c). The dead process must wait for
// that handler, which takes about a second with Ubuntu's, and a crash of a guest program is no business of the
// host's. getrlimit() shows a guest the 1 as 0. A program can raise its limit to the server's hard limit.
static struct rlimit guestCoreLimit(const struct rlimit& serverLimit) {
	struct rlimit limit = serverLimit;
	limit.rlim_cur = serverLimit.rlim_max == 0 ? 0 : 1;
	return limit;
};

static void perma_drop_privileges(uid_t uid, gid_t gid) {
	if (setresgid(gid, gid, gid) < 0) {
		fprintf(stderr, "Failed to drop group privileges\n");
		exit(1);
	}
	if (setresuid(uid, uid, uid) < 0) {
		fprintf(stderr, "Failed to drop user privileges\n");
		exit(1);
	}
};

static void regain_privileges() {
	if (seteuid(0) < 0) {
		fprintf(stderr, "Failed to regain root EUID\n");
		exit(1);
	}
	if (setegid(0) < 0) {
		fprintf(stderr, "Failed to regain root EGID\n");
		exit(1);
	}

	if (setresuid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
	if (setresgid(0, 0, 0) < 0) {
		fprintf(stderr, "Failed to regain root privileges\n");
		exit(1);
	}
};

// A mounted overlay can still be unusable: the kernel mounts it read-only when it cannot use the work
// directory, and opening proc through it has been seen to fail in a virtual machine.
static bool overlayIsUsable(int mergedFd) {
	struct statvfs st;
	if (fstatvfs(mergedFd, &st) != 0) {
		fprintf(stderr, "Cannot check the overlay: %s\n", strerror(errno));
		return false;
	}
	if (st.f_flag & ST_RDONLY) {
		fprintf(stderr, "The kernel mounted the overlay read-only: it cannot use the overlay's work directory (check free space too)\n");
		return false;
	}
	int procFd = openat(mergedFd, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (procFd < 0) {
		fprintf(stderr, "Cannot open proc through the overlay: %s\n", strerror(errno));
		return false;
	}
	close(procFd);
	return true;
};

#if DSERVER_ASAN
static void handle_leak_check(int signum) {
	__lsan_do_recoverable_leak_check();
};
#endif

// a handler can run on any thread, so it does nothing but flag the request and wake the main loop
static void handle_sigusr1(int signum) {
#if DSERVER_ASAN
	handle_leak_check(signum);
#endif
	const int saved = errno;
	DarlingServer::Server::requestProfileDump();
	DarlingServer::Server::requestStateDump();
	errno = saved;
};

int main(int argc, char** argv) {
	const char* prefix = NULL;
	uid_t originalUID = -1;
	gid_t originalGID = -1;
	int pipefd = -1;
	bool fix_permissions = false;
	pid_t launchdGlobalPID = -1;
	size_t prefix_length = 0;
	struct rlimit default_limit;
	struct rlimit increased_limit;
	FILE* nr_open_file = NULL;
	int childWaitFDs[2];
	struct rlimit core_limit;

	char *opts;
	char putOld[4096];
	char *p;

	if (argc < 6) {
		fprintf(stderr, "darlingserver is not meant to be started manually\n");
		exit(1);
	}

#if DSERVER_EXTENDED_DEBUG
	if (getenv("DSERVER_WAIT4DEBUGGER")) {
		volatile bool debugged = false;
		while (!debugged);
	}
#endif

	prefix = argv[1];
	sscanf(argv[2], "%d", &originalUID);
	sscanf(argv[3], "%d", &originalGID);
	sscanf(argv[4], "%d", &pipefd);

	// before any work on the prefix: Server binds <prefix>/.darlingserver.sock much later
	try {
		DarlingServer::checkSocketPathLength(std::string(prefix) + "/.darlingserver.sock");
	} catch (const std::exception& e) {
		fprintf(stderr, "%s\n", e.what());
		exit(1);
	}

	if (argv[5][0] == '1') {
		fix_permissions = true;
	}

	prefix_length = strlen(prefix);

	if (getuid() != 0 || getgid() != 0) {
		fprintf(stderr, "darlingserver needs to start as root\n");
		exit(1);
	}

	// temporarily drop privileges to perform some prefix work
	temp_drop_privileges(originalUID, originalGID);
	setupUserHome(prefix, originalUID);
	//setupCoredumpPattern();
	regain_privileges();

	// read the default rlimit so we can restore it for our children
	if (getrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
		fprintf(stderr, "Failed to read default FD rlimit: %s\n", strerror(errno));
		//exit(1);
	} else {
		// ASAN uses a rather obtuse way of closing descriptors for child processes it spawns,
		// and increasing the FD limit screws with it (it tries to close every single descriptor up to the FD limit).
#if !DSERVER_ASAN
		// read the system maximum
		nr_open_file = fopen("/proc/sys/fs/nr_open", "r");
		if (nr_open_file == NULL) {
			fprintf(stderr, "Warning: failed to open /proc/sys/fs/nr_open: %s\n", strerror(errno));
			increased_limit.rlim_cur = increased_limit.rlim_max = default_limit.rlim_max;
			//exit(1);
		} else {
			if (fscanf(nr_open_file, "%lu", &increased_limit.rlim_max) != 1) {
				fprintf(stderr, "Failed to read /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
			increased_limit.rlim_cur = increased_limit.rlim_max;
			if (fclose(nr_open_file) != 0) {
				fprintf(stderr, "Failed to close /proc/sys/fs/nr_open: %s\n", strerror(errno));
				exit(1);
			}
		}

		// now set our increased rlimit
		if (setrlimit(RLIMIT_NOFILE, &increased_limit) != 0) {
			struct rlimit fallback_limit = { default_limit.rlim_max, default_limit.rlim_max };
			if (default_limit.rlim_max > default_limit.rlim_cur &&
			    setrlimit(RLIMIT_NOFILE, &fallback_limit) == 0) {
				fprintf(stderr, "Info: increased FD rlimit to hard max %lu\n",
				        static_cast<unsigned long>(fallback_limit.rlim_max));
			} else {
				fprintf(stderr, "Warning: failed to increase FD rlimit: %s\n", strerror(errno));
			}
			//exit(1);
		}

#endif
	}

	if (getrlimit(RLIMIT_CORE, &core_limit) != 0) {
		fprintf(stderr, "Failed to read default core rlimit: %s\n", strerror(errno));
		core_limit.rlim_cur = core_limit.rlim_max = 0;
	} else {
		// increase the core limit to the maximum
		core_limit.rlim_cur = core_limit.rlim_max;

		if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
			fprintf(stderr, "Warning: failed to increase core limit: %s\n", strerror(errno));
		}
	}

	// Since overlay cannot be mounted inside user namespaces, we have to setup a new mount namespace
	// and do the mount while we can be root
	if (unshare(CLONE_NEWNS) != 0)
	{
		fprintf(stderr, "Cannot unshare PID and mount namespaces: %s\n", strerror(errno));
		exit(1);
	}

	int shmMountFlags = MS_NOSUID | MS_NODEV;
	// Workaround for dumb Microsoft bug: https://github.com/microsoft/WSL/issues/8777
	if (!isOnWsl1())
	{
		shmMountFlags |= MS_NOEXEC;
	}

	umount("/dev/shm");
	if (mount("tmpfs", "/dev/shm", "tmpfs", shmMountFlags, NULL) != 0)
	{
		fprintf(stderr, "Cannot mount new /dev/shm: %s\n", strerror(errno));
		exit(1);
	}

	if (shouldUseOverlayFs()) {
		// Because systemd marks / as MS_SHARED and we would inherit this into the overlay mount,
		// causing it not to be unmounted once the init process dies.
		if (mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL) != 0)
		{
			fprintf(stderr, "Cannot remount / as slave: %s\n", strerror(errno));
			exit(1);
		}

		opts = (char*) malloc(strlen(prefix)*2 + sizeof(LIBEXEC_PATH) + 100);

		const char* opts_fmt = "lowerdir=%s,upperdir=%s,workdir=%s.workdir,index=off";

		sprintf(opts, opts_fmt, LIBEXEC_PATH, prefix, prefix);

		// Mount overlay onto our prefix
		if (mount("overlay", prefix, "overlay", 0, opts) != 0)
		{
			if (errno == EINVAL) {
				opts_fmt = "lowerdir=%s,upperdir=%s,workdir=%s.workdir";
				sprintf(opts, opts_fmt, LIBEXEC_PATH, prefix, prefix);
				if (mount("overlay", prefix, "overlay", 0, opts) == 0) {
					goto mount_ok;
				}
			}
			fprintf(stderr, "Cannot mount overlay: %s\n", strerror(errno));
			exit(1);
		}

	mount_ok:
		free(opts);

		// xsim: AF_UNIX names are limited to 104 bytes, but guest paths expand
		// below a long prefix. Expose this prefix at the short alias /v in the
		// server-private mount namespace only ("/" is a slave mount here, so
		// nothing propagates to the container). libxsim_kernel authenticates the
		// alias by device and inode before using it; without it, unrepresentable
		// names are rejected rather than truncated.
		if (mkdir("/v", 0755) != 0 && errno != EEXIST) {
			fprintf(stderr, "Warning: cannot create AF_UNIX prefix alias /v: %s\n", strerror(errno));
		} else if (mount(prefix, "/v", NULL, MS_BIND, NULL) != 0) {
			fprintf(stderr, "Warning: cannot bind AF_UNIX prefix alias /v: %s\n", strerror(errno));
		}

		int mergedFd = open(prefix, O_PATH | O_DIRECTORY | O_CLOEXEC);
		if (mergedFd < 0 || !overlayIsUsable(mergedFd)) {
			fprintf(stderr, "Cannot use the overlay on %s. Use this prefix where it last worked, or another prefix here.\n", prefix);
			exit(1);
		}
		close(mergedFd);
	} else {
		std::string fromPath = LIBEXEC_PATH;
		std::string toPath = prefix;
		copyAndSetAttributes(fromPath, toPath);
	}

	// This is executed once at prefix creation
	if (fix_permissions) {
		const char* extra_paths[] = {
			"/private/etc/passwd",
			"/private/etc/master.passwd",
			"/private/etc/group",
		};
		char path[4096];

		fixPermissionsRecursive(prefix, originalUID, originalGID);

		path[sizeof(path) - 1] = '\0';
		strncpy(path, prefix, sizeof(path) - 1);
		for (size_t i = 0; i < sizeof(extra_paths) / sizeof(*extra_paths); ++i) {
			path[prefix_length] = '\0';
			strncat(path, extra_paths[i], sizeof(path) - 1);
			fixPermissionsRecursive(path, originalUID, originalGID);
		}
	}

	// temporarily drop privileges and do some prefix work
	temp_drop_privileges(originalUID, originalGID);
	darlingPreInit(prefix);
	regain_privileges();

	// Tell the parent we're ready
	write(pipefd, ".", 1);
	close(pipefd);

	setsid();

	// launchd's process reports through [0] that its setup is done; the server gives it the green light through [1].
	// Either side sees end-of-file instead if the other one exits first.
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, childWaitFDs) != 0) {
		std::cerr << "Failed to create the socket pair for launchd's process: " << strerror(errno) << std::endl;
		exit(1);
	}

	// we have to use `clone` rather than `fork` to create the process in its own PID namespace
	// and still be able to spawn new processes and threads of our own
	launchdGlobalPID = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, NULL, NULL, NULL, 0);

	if (launchdGlobalPID < 0) {
		fprintf(stderr, "Failed to fork to start launchd: %s\n", strerror(errno));
		exit(1);
	} else if (launchdGlobalPID == 0) {
		// this is the child
		close(childWaitFDs[1]);

		// Detach launchd into its own session + process group, so that any
		// signals it (or its children) broadcast via kill(0/-1, ...) or
		// killpg(0, ...) do not propagate back up to darlingserver / darling /
		// timeout (which all share the same pgrp by default). On ARM64 we
		// observed launchd's startup broadcasting SIGTRAP, killing the parents.
		if (setsid() == (pid_t)-1) {
			fprintf(stderr, "Warning: setsid() failed before launchd: %s\n", strerror(errno));
			// continue anyway
		}

		snprintf(putOld, sizeof(putOld), "%s/proc", prefix);

		// mount procfs for our new PID namespace
		if (mount("proc", putOld, "proc", 0, "") != 0)
		{
			fprintf(stderr, "Cannot mount procfs: %s\n", strerror(errno));
			exit(1);
		}

		// drop our privileges now
		perma_drop_privileges(originalUID, originalGID);
		prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

		struct rlimit launchd_core_limit = guestCoreLimit(core_limit);
		if (setrlimit(RLIMIT_CORE, &launchd_core_limit) != 0) {
			fprintf(stderr, "Warning: failed to set the core limit for launchd: %s\n", strerror(errno));
		}

		// decrease the FD limit back to the default
		if (setrlimit(RLIMIT_NOFILE, &default_limit) != 0) {
			fprintf(stderr, "Warning: failed to decrease FD limit back down for launchd: %s\n", strerror(errno));
			//exit(1);
		}

		// tell the parent that our namespace is set up
		if (!sendReadyByte(childWaitFDs[0])) {
			exit(1);
		}

		// wait for the parent to give us the green light; without it, the server is not there
		if (!readReadyByte(childWaitFDs[0])) {
			fprintf(stderr, "darlingserver did not start; not starting launchd\n");
			exit(1);
		}
		close(childWaitFDs[0]);

		spawnLaunchd(prefix);
		__builtin_unreachable();
	}

	// this is the parent
	close(childWaitFDs[0]);

	// without launchd there is nothing to serve: every launcher call would wait for it in vain
	if (!readReadyByte(childWaitFDs[1])) {
		fprintf(stderr, "launchd's process failed to set up its namespace\n");
		exit(1);
	}

	// Capture the actual waiting root child and old mm before dropping privilege.
	DarlingServer::Process::seedStartupRoot(launchdGlobalPID, DarlingServer::Config::defaultMldrPath.data());

	// drop our privileges
	perma_drop_privileges(originalUID, originalGID);
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

	std::thread([]() {
		(void)Xsim::SignatureCatalog::get();
	}).detach();

	// a client can exit while we are writing to one of its pipes or sockets;
	// that must fail with EPIPE instead of killing the server.
	// this is done only here, after launchd's process has been created, because an ignored
	// SIGPIPE survives execve() and launchd (and every process it spawns) must start with the default.
	signal(SIGPIPE, SIG_IGN);

	// SIGUSR1 logs the state of every thread and the profile (and, in a sanitizer build, also runs the leak check)
	struct sigaction state_dump_action{};
	state_dump_action.sa_handler = handle_sigusr1;
	state_dump_action.sa_flags = SA_RESTART;
	sigemptyset(&state_dump_action.sa_mask);
	sigaction(SIGUSR1, &state_dump_action, NULL);

	// Retain the actual created child before it can execute or send a call.
	DarlingServer::Process::seedSandboxRoot(launchdGlobalPID);
	// create the server
	auto server = new DarlingServer::Server(prefix);

	detachStdio();

	// tell the child to go ahead; the socket has been created
	sendReadyByte(childWaitFDs[1]);
	close(childWaitFDs[1]);

	// start the main loop
	server->start();

	// this should never happen
	std::cerr << "Server exited main loop!" << std::endl;
	delete server;

	return 1;
};
