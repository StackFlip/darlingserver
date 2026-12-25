// Who may suspend and resume another process: the rules of XNU's task_for_pid_posix_check().
extern "C" {
#include <task_for_pid_permission.h>
}

#include <cstdio>
#include <cstdlib>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

static xsim_credentials user(uint32_t uid, uint32_t gid) {
	xsim_credentials cred{};
	for (unsigned i = 0; i < 3; ++i) {
		cred.uid[i] = uid;
		cred.gid[i] = gid;
	}
	cred.ngroups = 1;
	cred.groups[0] = gid;
	return cred;
}

int main() {
	const auto root = user(0, 0), alice = user(501, 20), bob = user(502, 20);

	CHECK(xsim_task_for_pid_permitted(0, &root, &alice));
	CHECK(xsim_task_for_pid_permitted(0, &alice, &alice));
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &bob));
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &root));

	// the effective user decides for the caller, and all three for the target
	auto caller = root;
	caller.uid[XSIM_EFFECTIVE_ID] = 501;
	CHECK(!xsim_task_for_pid_permitted(0, &caller, &root));
	CHECK(xsim_task_for_pid_permitted(0, &caller, &alice) == 0); // group 20 is not one of its groups
	for (unsigned i = 0; i < 3; ++i) {
		auto target = alice;
		target.uid[i] = 0;
		CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));
	}

	// every group of the target has to be one of the caller, in its list or as real or saved group
	auto target = alice;
	target.groups[target.ngroups++] = 80;
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));
	caller = alice;
	caller.groups[caller.ngroups++] = 80;
	CHECK(xsim_task_for_pid_permitted(0, &caller, &target));
	CHECK(xsim_task_for_pid_permitted(0, &caller, &alice));
	caller = alice;
	caller.gid[XSIM_SAVED_ID] = 80;
	CHECK(xsim_task_for_pid_permitted(0, &caller, &target));
	target = alice;
	target.gid[XSIM_REAL_ID] = 80;
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));
	target = alice;
	target.gid[XSIM_SAVED_ID] = 80;
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));
	target = alice;
	target.ngroups = 0;
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));

	// a target that changed its credentials is for root and for itself only
	target = alice;
	target.changed = 1;
	CHECK(!xsim_task_for_pid_permitted(0, &alice, &target));
	CHECK(xsim_task_for_pid_permitted(1, &target, &target));
	CHECK(xsim_task_for_pid_permitted(0, &root, &target));

	// nothing is decided on credentials that are not settled yet
	target = alice;
	target.flags = XSIM_CRED_FORK_UNRESOLVED;
	CHECK(!xsim_task_for_pid_permitted(0, &root, &target));
	CHECK(!xsim_task_for_pid_permitted(0, &target, &alice));

	puts("PASS: task_for_pid_permission");
}
