// Copyright (C) 2026 Lubos Dolezel
//
// Which work intervals a program without the com.apple.private.kernel.work-interval entitlement may create.
// UIKit and AppKit create a WORK_INTERVAL_TYPE_CA_CLIENT interval in every application, without the
// "unrestricted" flag, and raise an exception when that fails: scrolling ended the application.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

typedef struct work_interval* work_interval_t;
extern int work_interval_create(work_interval_t* interval, uint32_t flags);
extern int work_interval_destroy(work_interval_t interval);

// from xnu's bsd/sys/work_interval.h
#define FLAG_GROUP 0x2u
#define FLAG_UNRESTRICTED 0x4u
#define TYPE_DEFAULT (0x0u << 28)
#define TYPE_CA_RENDER_SERVER (0x2u << 28)
#define TYPE_CA_CLIENT (0x3u << 28)

static int check(const char* name, uint32_t flags, int expected)
{
	work_interval_t interval = NULL;
	int result = work_interval_create(&interval, flags) == 0 ? 0 : errno;
	if (result == 0 && work_interval_destroy(interval) != 0) {
		printf("FAIL %s: destroy: errno %d\n", name, errno);
		return 1;
	}
	printf("%s %s: errno %d, expected %d\n", result == expected ? "ok" : "FAIL", name, result, expected);
	return result != expected;
}

int main(void)
{
	int failures = 0;
	failures += check("application interval", TYPE_CA_CLIENT, 0);
	// XNU gives a task one of these in its life, also after the first was destroyed.
	failures += check("second application interval", TYPE_CA_CLIENT, EALREADY);
	failures += check("application interval with a group", TYPE_CA_CLIENT | FLAG_GROUP, EALREADY);
	failures += check("unrestricted group", TYPE_DEFAULT | FLAG_GROUP | FLAG_UNRESTRICTED, 0);
	failures += check("group without the entitlement", TYPE_DEFAULT | FLAG_GROUP, EPERM);
	failures += check("render server without the entitlement", TYPE_CA_RENDER_SERVER, EPERM);
	failures += check("render server marked unrestricted", TYPE_CA_RENDER_SERVER | FLAG_UNRESTRICTED, EINVAL);
	return failures != 0;
}
