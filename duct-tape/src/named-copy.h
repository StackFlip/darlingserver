/* Linux backing for MAP_MEM_VM_COPY. Copying is required here: unlike SHARE,
 * a later source write must not change the entry or another private mapping.
 * Included after memory.c's libc declarations and copyinmap implementation.
 * No original mapping is replaced and no Apple bytes are changed. */
static int dtape_named_copy_fd(vm_map_t map, uint64_t address, uint64_t size) {
    int fd = memfd_create("xsim-named-copy", MFD_CLOEXEC);
    if (fd < 0) return -1;
    if (ftruncate(fd, size)) { close(fd); return -1; }
    void* bytes = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (bytes == MAP_FAILED) { close(fd); return -1; }
    kern_return_t result = copyinmap(map, address, bytes, size);
    munmap(bytes, size);
    if (result != KERN_SUCCESS) { close(fd); return -1; }
    return fd;
}

static int dtape_named_copy_clone(int source, uint64_t offset, uint64_t size) {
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
