/* Shared with the synthetic task/pidfd fixture; included only after task types. */
int xsim_terminate_task(dtape_task_t* dtask, int signal, int (*deliver)(void*, int), void* context) {
    task_t task = &dtask->xnu_task;
    task_lock(task);
    int result = -45;
    if (!task->active) result = -3;
    else if (!task->suspend_count && !task->user_stop_count &&
        !task->effective_policy.tep_darwinbg && !task->effective_policy.tep_lowpri_cpu &&
        !task->effective_policy.tep_io_tier && !task->effective_policy.tep_tal_engaged &&
        !task->effective_policy.tep_suppressed_cpu && !task->effective_policy.tep_qos_clamp &&
        !task->effective_policy.tep_qos_ceiling) {
        struct task_requested_policy old_requested = task->requested_policy;
        struct task_effective_policy old_effective = task->effective_policy;
        task->requested_policy.trp_terminated = 1;
        task->effective_policy.tep_terminated = 1;
        task->effective_policy.tep_role = TASK_UNSPECIFIED;
        result = deliver(context, signal);
        if (result) {
            task->requested_policy = old_requested;
            task->effective_policy = old_effective;
        } else result = signal;
    }
    task_unlock(task);
    return result;
}
