/* NAMED_CREATE owns a fresh Linux shmem object, initially zero-filled.
 * XNU xnu-12377.1.9 vm_memory_entry.c:286-475: round the requested
 * extent, true-share the object, and start purgeable objects NONVOLATILE.
 * State transitions remain unsupported; no page can be discarded by us.
 * The fd owns the object until last send right; Linux VMAs keep the pages
 * alive independently after the entry is destroyed. */
static kern_return_t dtape_named_create(memory_object_size_t requested,
        memory_object_offset_t offset, vm_prot_t permission,
        memory_object_size_t* size, ipc_port_t* object_handle) {
    uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE), end, extent;
    vm_prot_t protection = permission & VM_PROT_ALL;
    *size = 0;
    *object_handle = IPC_PORT_NULL;
    /* A ledger tag only says on whose account the memory is. Linux counts it
     * for each process that uses it. */
    permission &= ~MAP_MEM_LEDGER_TAGGED;
    if ((permission & ~(VM_PROT_ALL | MAP_MEM_NAMED_CREATE | MAP_MEM_PURGABLE)) ||
        !(permission & MAP_MEM_NAMED_CREATE)) return KERN_NOT_SUPPORTED;
    if (!requested) return KERN_SUCCESS;
    if ((permission & MAP_MEM_PURGABLE) && !(protection & VM_PROT_WRITE))
        return KERN_INVALID_ARGUMENT;
    if (__builtin_add_overflow(offset, requested, &end) ||
        __builtin_add_overflow(end, page - 1, &end)) return KERN_INVALID_ARGUMENT;
    extent = (end & ~(page - 1)) - (offset & ~(page - 1));
    if (extent / page > 0xffffffffULL) return KERN_FAILURE;
    int fd = memfd_create("xsim-named-create", MFD_CLOEXEC);
    if (fd < 0) return KERN_RESOURCE_SHORTAGE;
    if (ftruncate(fd, extent)) { close(fd); return KERN_RESOURCE_SHORTAGE; }
    if (!(protection & VM_PROT_WRITE)) {
        int readonly = dtape_reopen_descriptor_readonly(fd);
        close(fd);
        if (readonly < 0) return KERN_RESOURCE_SHORTAGE;
        fd = readonly;
    }
    vm_named_entry_t entry = kalloc(sizeof(*entry));
    if (!entry) { close(fd); return KERN_RESOURCE_SHORTAGE; }
    memset(entry, 0, sizeof(*entry));
    named_entry_lock_init(entry);
    entry->backing.copy = VM_MAP_COPY_NULL;
    entry->internal = TRUE;
    entry->protection = protection;
    entry->size = extent;
    entry->ref_count = 1;
    entry->dtape_backing_fd = fd;
    entry->dtape_ro_fd = -1;
    entry->dtape_owns_backing_fd = 1;
    /* No public control operation reports this state until it has a backend. */
    entry->dtape_purgable_state = (permission & MAP_MEM_PURGABLE) ?
        VM_PURGABLE_NONVOLATILE : VM_PURGABLE_DENY;
    *object_handle = ipc_kobject_alloc_port((ipc_kobject_t)entry, IKOT_NAMED_ENTRY,
        IPC_KOBJECT_ALLOC_MAKE_SEND | IPC_KOBJECT_ALLOC_NSREQUEST);
    *size = extent;
    return KERN_SUCCESS;
}
