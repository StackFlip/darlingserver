/* Linux backing for MAP_MEM_VM_COPY. Copying is required here: unlike SHARE,
 * a later source write must not change the entry or another private mapping.
 * Included after memory.c's libc declarations and copyinmap implementation.
 * No original mapping is replaced and no Apple bytes are changed. */
/* Forward-declared host glibc helpers; memory.c builds with XNU headers. */
long pread(int fd, void* buf, size_t count, long offset);
long write(int fd, const void* buf, size_t count);
extern int* __errno_location(void);
#define DTAPE_LINUX_EINTR 4

static _Thread_local unsigned char dtape_named_copy_buf[262144];

static int dtape_write_all_named(int fd, const unsigned char* buf, size_t count) {
    size_t written = 0;
    while (written < count) {
        long n = write(fd, buf + written, count - written);
        if (n < 0) {
            if (*__errno_location() == DTAPE_LINUX_EINTR) continue;
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

static int dtape_named_copy_fd(vm_map_t map, uint64_t address, uint64_t size) {
    int fd = memfd_create("xsim-named-copy", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (size <= sizeof(dtape_named_copy_buf)) {
        if (copyinmap(map, address, dtape_named_copy_buf, (size_t)size) != KERN_SUCCESS ||
            dtape_write_all_named(fd, dtape_named_copy_buf, (size_t)size) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    if (ftruncate(fd, size)) { close(fd); return -1; }
    void* bytes = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (bytes == MAP_FAILED) { close(fd); return -1; }
    kern_return_t result = copyinmap(map, address, bytes, size);
    munmap(bytes, size);
    if (result != KERN_SUCCESS) { close(fd); return -1; }
    return fd;
}

static int dtape_named_copy_clone(int source, uint64_t offset, uint64_t size) {
    if (size <= sizeof(dtape_named_copy_buf)) {
        size_t total = 0;
        while (total < (size_t)size) {
            long n = pread(source, dtape_named_copy_buf + total, (size_t)size - total, (long)(offset + total));
            if (n < 0) {
                if (*__errno_location() == DTAPE_LINUX_EINTR) continue;
                return -1;
            }
            if (n == 0) {
                return -1;
            }
            total += (size_t)n;
        }
        int fd = memfd_create("xsim-named-copy-map", MFD_CLOEXEC);
        if (fd < 0) return -1;
        if (dtape_write_all_named(fd, dtape_named_copy_buf, (size_t)size) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    }
    void* bytes = mmap(NULL, size, PROT_READ, MAP_PRIVATE, source, offset);
    if (bytes == MAP_FAILED) return -1;
    int fd = memfd_create("xsim-named-copy-map", MFD_CLOEXEC);
    if (fd < 0) { munmap(bytes, size); return -1; }
    if (ftruncate(fd, size)) { close(fd); munmap(bytes, size); return -1; }
    void* destination = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (destination == MAP_FAILED) { close(fd); munmap(bytes, size); return -1; }
    memcpy(destination, bytes, size);
    munmap(destination, size);
    munmap(bytes, size);
    return fd;
}
