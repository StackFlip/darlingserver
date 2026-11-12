/* Included by duct-tape/src/memory.c, under the existing per-map VM locks.
 * XNU xnu-12377.1.9: vm_user.c:956-993; vm_map.c:19484-19916.
 */
struct dtape_remap_splice {
    dtape_map_shared_entry_t *old[8], *keep[16];
    size_t old_count, keep_count;
};

static void dtape_remap_splice_discard(struct dtape_remap_splice *s)
{
    for (size_t i = 0; i < s->keep_count; ++i)
        dtape_map_shared_entry_destroy(s->keep[i]);
    s->keep_count = 0;
}

/* Allocate every split before touching either the VMA or the index. */
static kern_return_t dtape_remap_splice_prepare(vm_map_t map, uint64_t start,
                                               uint64_t size, struct dtape_remap_splice *s)
{
    dtape_map_shared_entry_t *entry;
    uint64_t end = start + size;
    RB_FOREACH(entry, dtape_map_shared_entry_head, &map->shared_entries) {
        uint64_t last = entry->address + entry->size;
        if (last <= start || entry->address >= end) continue;
        if (s->old_count == 8) { dtape_remap_splice_discard(s); return KERN_NOT_SUPPORTED; }
        s->old[s->old_count++] = entry;
        if (entry->address < start) {
            dtape_map_shared_entry_t *left = dtape_map_shared_entry_create(
                entry->address, start - entry->address, entry->page_offset, entry->descriptor);
            if (!left) { dtape_remap_splice_discard(s); return KERN_RESOURCE_SHORTAGE; }
            s->keep[s->keep_count++] = left;
        }
        if (last > end) {
            dtape_map_shared_entry_t *right = dtape_map_shared_entry_create(
                end, last - end, entry->page_offset + dtape_byte_count_to_page_count_round_down(end - entry->address), entry->descriptor);
            if (!right) { dtape_remap_splice_discard(s); return KERN_RESOURCE_SHORTAGE; }
            s->keep[s->keep_count++] = right;
        }
    }
    return KERN_SUCCESS;
}

static void dtape_remap_splice_commit(vm_map_t map, struct dtape_remap_splice *s)
{
    for (size_t i = 0; i < s->old_count; ++i) {
        RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, s->old[i]);
        dtape_map_shared_entry_destroy(s->old[i]);
    }
    for (size_t i = 0; i < s->keep_count; ++i)
        dtape_map_insert_shared_entry_locked(map, s->keep[i]);
    s->keep_count = 0;
}

static kern_return_t mach_vm_remap_external_xsim_unlocked(vm_map_t target_map,
    mach_vm_offset_t *address, mach_vm_size_t size, mach_vm_offset_t mask,
    int flags, vm_map_t src_map, mach_vm_offset_t memory_address, boolean_t copy,
    vm_prot_t *cur_protection, vm_prot_t *max_protection, vm_inherit_t inheritance)
{
    const uint64_t page_mask = sysconf(_SC_PAGESIZE) - 1;
    uint64_t start = memory_address & ~page_mask, offset = memory_address & page_mask;
    uint64_t span = size, target = *address & ~page_mask, mapped = 0, page_offset = 0;
    int current = 0, maximum = 0, source_inherit = 0;
    dtape_memory_region_info_t region;
    dtape_map_shared_descriptor_t *descriptor = NULL;
    dtape_map_shared_entry_t *source_entry = NULL, *target_entry = NULL, *entry;
    struct dtape_remap_splice splice = {0};
    void *buffer = NULL;
    int fd = -1;
    kern_return_t kr;
    bool anywhere = (flags & VM_FLAGS_ANYWHERE) != 0;

    *cur_protection = *max_protection = VM_PROT_NONE;
    if (!size || size > UINT64_MAX - page_mask || inheritance < VM_INHERIT_SHARE ||
        inheritance > VM_INHERIT_NONE || (copy != FALSE && copy != TRUE) ||
        (flags & ~(VM_FLAGS_ANYWHERE | VM_FLAGS_OVERWRITE | VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_ALIAS_MASK)))
        return KERN_INVALID_ARGUMENT;
    if (flags & VM_FLAGS_RETURN_DATA_ADDR) {
        if (span > UINT64_MAX - offset - page_mask) return KERN_INVALID_ARGUMENT;
        span += offset;
    }
    span = (span + page_mask) & ~page_mask;
    if (start > src_map->max_offset || span > src_map->max_offset - start)
        return KERN_INVALID_ADDRESS;
    if (!anywhere && (!target || target > target_map->max_offset || span > target_map->max_offset - target))
        return KERN_INVALID_ADDRESS;
    if (!anywhere && (target & mask)) return KERN_NO_SPACE;
    if (mask > page_mask || (flags & VM_FLAGS_ALIAS_MASK) || (!copy && inheritance == VM_INHERIT_COPY))
        return KERN_NOT_SUPPORTED;
    if (!dtape_hooks->task_remap_info || !dtape_hooks->task_remap_file) return KERN_NOT_SUPPORTED;
    kr = dtape_hooks->task_remap_info(src_map->dtape_task->context, start, &region, &maximum, &source_inherit);
    if (kr) return kr;
    if (region.start_address > start || region.page_count > UINT64_MAX / (page_mask + 1) ||
        region.page_count * (page_mask + 1) < start - region.start_address + span)
        return KERN_NOT_SUPPORTED; /* heterogeneous source VMAs need a range extractor */
    current = region.protection;
    /* The memfd backend cannot enforce a smaller may-protect ceiling. */
    if (maximum != VM_PROT_ALL) return KERN_NOT_SUPPORTED;
    /* XNU can alias unreadable VM objects without user-space copying. */
    if (!(current & VM_PROT_READ)) return KERN_NOT_SUPPORTED;

    if (!copy) {
        dtape_mutex_lock(&src_map->shared_entry_lock);
        RB_FOREACH(entry, dtape_map_shared_entry_head, &src_map->shared_entries) {
            if (entry->address + entry->size <= start || entry->address >= start + span) continue;
            if (descriptor || entry->address > start || entry->size < start - entry->address + span) {
                dtape_mutex_unlock(&src_map->shared_entry_lock);
                if (descriptor) dtape_map_shared_descriptor_release(descriptor);
                return KERN_NOT_SUPPORTED;
            }
            descriptor = entry->descriptor;
            page_offset = entry->page_offset + (start - entry->address) / (page_mask + 1);
            dtape_map_shared_descriptor_retain(descriptor);
        }
        dtape_mutex_unlock(&src_map->shared_entry_lock);
        /* Copying an untracked shared VMA would sever its other aliases. */
        if (!descriptor && region.shared) return KERN_NOT_SUPPORTED;
    }
    if (!descriptor) {
        fd = memfd_create("darling-remapped", MFD_CLOEXEC);
        if (fd < 0 || ftruncate(fd, span)) { kr = KERN_RESOURCE_SHORTAGE; goto out; }
        buffer = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (buffer == MAP_FAILED) { buffer = NULL; kr = KERN_RESOURCE_SHORTAGE; goto out; }
        kr = copyinmap(src_map, start, buffer, span);
        if (kr) goto out;
        descriptor = dtape_map_shared_descriptor_create(fd, span);
        if (!descriptor) { kr = KERN_RESOURCE_SHORTAGE; goto out; }
        fd = -1;
        if (!copy) {
            source_entry = dtape_map_shared_entry_create(start, span, 0, descriptor);
            if (!source_entry) { kr = KERN_RESOURCE_SHORTAGE; goto out; }
        }
    }
    /* Allocate the target record and all replacement fragments before mmap. */
    if (!copy) {
        target_entry = dtape_map_shared_entry_create(0, span, page_offset, descriptor);
        if (!target_entry) { kr = KERN_RESOURCE_SHORTAGE; goto out; }
    }
    if (source_entry) {
        kr = dtape_hooks->task_remap_file(src_map->dtape_task->context, descriptor->memfd,
            span / (page_mask + 1), current, start, 0,
            dtape_memory_flag_fixed | dtape_memory_flag_overwrite, FALSE,
            source_inherit == VM_INHERIT_NONE ? VM_INHERIT_NONE : VM_INHERIT_SHARE, &mapped);
        if (kr) goto out;
        dtape_map_insert_shared_entry(src_map, source_entry);
        source_entry = NULL;
    }
    dtape_mutex_lock(&target_map->shared_entry_lock);
    if (!anywhere) {
        kr = dtape_remap_splice_prepare(target_map, target, span, &splice);
        if (kr) { dtape_mutex_unlock(&target_map->shared_entry_lock); goto out; }
    }
    kr = dtape_hooks->task_remap_file(target_map->dtape_task->context, descriptor->memfd,
        span / (page_mask + 1), current, anywhere ? 0 : target, page_offset,
        (anywhere ? 0 : dtape_memory_flag_fixed) | ((flags & VM_FLAGS_OVERWRITE) ? dtape_memory_flag_overwrite : 0),
        copy, inheritance, &mapped);
    if (!kr) {
        dtape_remap_splice_commit(target_map, &splice);
        if (target_entry) {
            target_entry->address = mapped;
            dtape_map_insert_shared_entry_locked(target_map, target_entry);
            target_entry = NULL;
        }
        *address = mapped + ((flags & VM_FLAGS_RETURN_DATA_ADDR) ? offset : 0);
        *cur_protection = current;
        *max_protection = maximum;
    }
    dtape_mutex_unlock(&target_map->shared_entry_lock);
out:
    dtape_remap_splice_discard(&splice);
    if (buffer) munmap(buffer, span);
    if (source_entry) dtape_map_shared_entry_destroy(source_entry);
    if (target_entry) dtape_map_shared_entry_destroy(target_entry);
    if (descriptor) dtape_map_shared_descriptor_release(descriptor);
    if (fd >= 0) close(fd);
    return kr;
}
