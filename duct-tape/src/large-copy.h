/*
 * Content that many programs copy.
 *
 * iOS hands its app database (4 MB) to about 50 programs, and each copies it with mach_vm_copy(). XNU copies on write,
 * so they share the pages. A real copy for each costs hundreds of megabytes. So the server recognizes a large copy with
 * content that it has seen before, keeps that content in a memory file that can no longer be written, and lets programs
 * map the file privately.
 *
 * Content that comes once, as most does, is only noted: reading its first bytes is all it costs.
 *
 * Included by memory.c, and by tests/large-copy.sh.
 */
#ifndef DTAPE_LARGE_COPY_H
#define DTAPE_LARGE_COPY_H

#define DTAPE_LARGE_COPY_MIN (1ULL << 20)
#define DTAPE_LARGE_COPY_MAX (8ULL << 20)
#define DTAPE_LARGE_COPY_KEPT 4
#define DTAPE_LARGE_COPY_KEPT_BYTES (16ULL << 20)
// copies are compared in pieces of this size, and noted by the first one
#define DTAPE_LARGE_COPY_PIECE (64u << 10)
#define DTAPE_LARGE_COPY_NOTED 32

#define DTAPE_MFD_ALLOW_SEALING 0x2
#define DTAPE_F_ADD_SEALS 1033
// no one can resize the file, map it shared and writable, or change the seals
#define DTAPE_LARGE_COPY_SEALS (0x1 /* SEAL */ | 0x2 /* SHRINK */ | 0x4 /* GROW */ | 0x10 /* FUTURE_WRITE */)

typedef struct dtape_large_copy {
	uint32_t refs;
	int fd;
	uint64_t size;
	uint64_t mark;
	void* data;
	uint64_t last_use;
} dtape_large_copy_t;

// Reads a piece of the memory that is copied. Must not suspend.
typedef bool (*dtape_large_copy_read_f)(void* context, uint64_t offset, void* to, size_t length);

static volatile int dtape_large_copy_lock_word = 0;
static dtape_large_copy_t* dtape_large_copies[DTAPE_LARGE_COPY_KEPT];
static uint64_t dtape_large_copy_clock = 0;
static uint64_t dtape_large_copy_noted[DTAPE_LARGE_COPY_NOTED];
static unsigned int dtape_large_copy_next_note = 0;

// Held for a few instructions only: nothing under it may suspend, compare or free memory.
static void dtape_large_copy_lock(void) {
	while (__atomic_test_and_set(&dtape_large_copy_lock_word, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}
};

static void dtape_large_copy_unlock(void) {
	__atomic_clear(&dtape_large_copy_lock_word, __ATOMIC_RELEASE);
};

static void dtape_large_copy_release(dtape_large_copy_t* large) {
	if (large == NULL || __atomic_sub_fetch(&large->refs, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	munmap(large->data, large->size);
	close(large->fd);
	free(large);
};

// A number for a copy of this size that starts like this. Different copies can have the same one.
static uint64_t dtape_large_copy_mark(const uint64_t* piece, uint64_t size) {
	uint64_t mark = size;
	for (size_t i = 0; i < DTAPE_LARGE_COPY_PIECE / sizeof(*piece); ++i) {
		mark = (mark ^ piece[i]) * 0x9e3779b97f4a7c15ULL;
		mark ^= mark >> 32;
	}
	return mark | 1; // 0 is an unused note
};

// Reads the whole copy into a new file. NULL when that is not possible.
static dtape_large_copy_t* dtape_large_copy_create(uint64_t size, uint64_t mark, dtape_large_copy_read_f read, void* context) {
	dtape_large_copy_t* large = calloc(1, sizeof(*large));
	if (large == NULL) {
		return NULL;
	}
	large->refs = 1;
	large->size = size;
	large->mark = mark;
	large->fd = memfd_create("xsim-large-copy", MFD_CLOEXEC | DTAPE_MFD_ALLOW_SEALING);
	if (large->fd < 0) {
		free(large);
		return NULL;
	}
	large->data = ftruncate(large->fd, size) == 0 ? mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, large->fd, 0) : MAP_FAILED;
	if (large->data == MAP_FAILED) {
		close(large->fd);
		free(large);
		return NULL;
	}
	if (!read(context, 0, large->data, size) || mprotect(large->data, size, PROT_READ) != 0 ||
	    fcntl(large->fd, DTAPE_F_ADD_SEALS, DTAPE_LARGE_COPY_SEALS) != 0) {
		dtape_large_copy_release(large);
		return NULL;
	}
	return large;
};

// Keeps the content for later copies, in place of what was not used for longest.
static void dtape_large_copy_keep(dtape_large_copy_t* large) {
	dtape_large_copy_t* replaced[DTAPE_LARGE_COPY_KEPT] = { NULL };
	int free_slot = -1;

	dtape_large_copy_lock();
	while (true) {
		uint64_t bytes = large->size;
		int oldest = -1;
		free_slot = -1;
		for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) {
			if (dtape_large_copies[i] == NULL) {
				free_slot = i;
				continue;
			}
			bytes += dtape_large_copies[i]->size;
			if (oldest < 0 || dtape_large_copies[i]->last_use < dtape_large_copies[oldest]->last_use) {
				oldest = i;
			}
		}
		if (free_slot >= 0 && bytes <= DTAPE_LARGE_COPY_KEPT_BYTES) {
			break;
		}
		replaced[oldest] = dtape_large_copies[oldest];
		dtape_large_copies[oldest] = NULL;
	}
	__atomic_add_fetch(&large->refs, 1, __ATOMIC_RELAXED);
	large->last_use = ++dtape_large_copy_clock;
	dtape_large_copies[free_slot] = large;
	dtape_large_copy_unlock();

	for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) {
		dtape_large_copy_release(replaced[i]);
	}
};

static bool dtape_large_copy_equal(const dtape_large_copy_t* large, void* piece, dtape_large_copy_read_f read, void* context) {
	for (uint64_t offset = 0; offset < large->size; offset += DTAPE_LARGE_COPY_PIECE) {
		uint64_t left = large->size - offset;
		size_t length = left < DTAPE_LARGE_COPY_PIECE ? left : DTAPE_LARGE_COPY_PIECE;
		if (!read(context, offset, piece, length) || memcmp((const char*)large->data + offset, piece, length) != 0) {
			return false;
		}
	}
	return true;
};

// Returns a reference to a file with the content that is copied, or NULL when the memory should really be copied: its
// content did not come before. `piece` is room for DTAPE_LARGE_COPY_PIECE bytes.
static dtape_large_copy_t* dtape_large_copy_find(uint64_t size, void* piece, dtape_large_copy_read_f read, void* context) {
	if (size < DTAPE_LARGE_COPY_MIN || size > DTAPE_LARGE_COPY_MAX || !read(context, 0, piece, DTAPE_LARGE_COPY_PIECE)) {
		return NULL;
	}
	uint64_t mark = dtape_large_copy_mark(piece, size);

	dtape_large_copy_t* like[DTAPE_LARGE_COPY_KEPT] = { NULL };
	bool noted = false;
	dtape_large_copy_lock();
	for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) {
		if (dtape_large_copies[i] != NULL && dtape_large_copies[i]->mark == mark && dtape_large_copies[i]->size == size) {
			like[i] = dtape_large_copies[i];
			like[i]->last_use = ++dtape_large_copy_clock;
			__atomic_add_fetch(&like[i]->refs, 1, __ATOMIC_RELAXED);
		}
	}
	for (int i = 0; i < DTAPE_LARGE_COPY_NOTED; ++i) {
		noted = noted || dtape_large_copy_noted[i] == mark;
	}
	if (!noted) {
		dtape_large_copy_noted[dtape_large_copy_next_note++ % DTAPE_LARGE_COPY_NOTED] = mark;
	}
	dtape_large_copy_unlock();

	dtape_large_copy_t* same = NULL;
	for (int i = 0; i < DTAPE_LARGE_COPY_KEPT; ++i) {
		if (like[i] != NULL && same == NULL && dtape_large_copy_equal(like[i], piece, read, context)) {
			same = like[i];
		} else {
			dtape_large_copy_release(like[i]);
		}
	}
	if (same == NULL && noted) {
		same = dtape_large_copy_create(size, mark, read, context);
		if (same != NULL) {
			dtape_large_copy_keep(same);
		}
	}
	return same;
};

#endif // DTAPE_LARGE_COPY_H
