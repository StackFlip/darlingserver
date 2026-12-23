/* XNU fileports (bsd/kern/kern_descrip.c sys_fileport_makeport and
 * sys_fileport_makefd, osfmk/kern/ipc_misc.c) for Linux-backed descriptors.
 *
 * The fileglob of a fileport is the server's own reference to the caller's
 * Linux open file description, received by SCM_RIGHTS. The port is a real
 * IKOT_FILEPORT kobject with an armed no-senders request; XNU's unchanged
 * fileport_notify releases that reference when the last send right goes
 * away. makefd duplicates the reference, so the recipient shares the same
 * open file description (offset and status flags), like XNU's shared fileglob.
 */
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/log.h>
#include <kern/ipc_kobject.h>
#include <kern/ipc_misc.h>
#include <kern/kalloc.h>
#include <ipc/ipc_object.h>
#include <ipc/ipc_port.h>
#include <mach/mach_port.h>

int close(int fd);
int fcntl(int fd, int cmd, ...);
int* __errno_location(void);

#define DTAPE_F_DUPFD_CLOEXEC 1030
#define DTAPE_LINUX_EMFILE 24
#define DTAPE_LINUX_ENFILE 23

struct dtape_fileport_file {
	int fd;
	void (*release)(void*);
	void* context;
};

/* ipc_misc.c:94-99 calls this after the last send right is gone. */
void fileport_releasefg(struct fileglob* fg) {
	struct dtape_fileport_file* file = (struct dtape_fileport_file*)fg;

	close(file->fd);
	if (file->release) {
		file->release(file->context);
	}
	kfree(file, sizeof(*file));
};

int dtape_fileport_makeport(dtape_task_t* task, int* fd, uint32_t* out_name) {
	return dtape_fileport_makeport_with_release(task, fd, out_name, NULL, NULL);
};

/* kern_descrip.c:5880-5946. *fd is consumed (set to -1) once the port owns
 * it; on any later failure the port's no-senders path closes it. `release`
 * is called exactly once with `context`: when the last send right goes away,
 * or before this returns an error. */
int dtape_fileport_makeport_with_release(dtape_task_t* task, int* fd, uint32_t* out_name, void (*release)(void*), void* context) {
	struct dtape_fileport_file* file;
	ipc_port_t fileport;
	mach_port_name_t name;

	if (!task->xnu_task.active) {
		if (release) {
			release(context);
		}
		return -3; /* ESRCH */
	}

	file = kalloc(sizeof(*file));
	if (!file) {
		if (release) {
			release(context);
		}
		return -35; /* EAGAIN: resource shortage */
	}
	file->fd = *fd;
	file->release = release;
	file->context = context;

	fileport = fileport_alloc((struct fileglob*)file);
	if (fileport == IPC_PORT_NULL) {
		kfree(file, sizeof(*file));
		if (release) {
			release(context);
		}
		return -35; /* EAGAIN */
	}
	*fd = -1;

	/* Destroys the right (and so releases the file) on failure. */
	name = ipc_port_copyout_send(fileport, task->xnu_task.itk_space);
	if (!MACH_PORT_VALID(name)) {
		return -22; /* EINVAL */
	}

	*out_name = name;
	return 0;
};

/* sys_fileport_makeport's error path: drop the name it copied out. */
void dtape_fileport_deallocate_name(dtape_task_t* task, uint32_t name) {
	(void)mach_port_deallocate(task->xnu_task.itk_space, name);
};

/* kern_descrip.c:6026-6049 and 5978-6011. A failed typed send copyin, or a
 * right that does not name an active fileport, is EINVAL. The caller's own
 * right is copied, never consumed. */
int dtape_fileport_makefd(dtape_task_t* task, uint32_t name, int* out_fd) {
	ipc_object_t object = IO_NULL;
	struct dtape_fileport_file* file;
	int result = -22; /* EINVAL */

	if (!MACH_PORT_VALID(name)) {
		return -22;
	}
	if (ipc_object_copyin(task->xnu_task.itk_space, name, MACH_MSG_TYPE_COPY_SEND,
	    &object, 0, NULL, 0) != KERN_SUCCESS) {
		return -22;
	}

	/* The copied send right keeps the port and its file alive here. */
	file = (struct dtape_fileport_file*)fileport_port_to_fileglob((ipc_port_t)object);
	if (file) {
		int fd = fcntl(file->fd, DTAPE_F_DUPFD_CLOEXEC, 0);
		if (fd >= 0) {
			*out_fd = fd;
			result = 0;
		} else {
			int error = *__errno_location();
			/* The server cannot hold another reference: a resource shortage,
			 * not a property of the caller's descriptor table. */
			result = (error == DTAPE_LINUX_EMFILE || error == DTAPE_LINUX_ENFILE) ? -23 /* ENFILE */ : -12 /* ENOMEM */;
		}
	}

	ipc_port_release_send((ipc_port_t)object);
	return result;
};
