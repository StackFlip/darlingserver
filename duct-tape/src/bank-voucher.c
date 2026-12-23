/* Source-backed BANK voucher routing metadata for Darling's real voucher
 * machinery. This is a separate bounded manager, not bank_task_t accounting:
 * no ledger, persona, thread-group or task.bank_context is fabricated.
 * Semantics/reference sources are recorded in docs/bank-voucher-progress.md. */
#include <ipc/ipc_voucher.h>
#include <bank/bank_types.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/task.h>
#include <libkern/libkern.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>

struct xsim_bank_value {
    struct xsim_bank_value *next;
    task_t holder,merchant,originator,proximate;
    boolean_t account;
};
struct xsim_bank_roles {task_t holder,merchant,originator,proximate;boolean_t account;};
static lck_mtx_t bank_lock;
static struct xsim_bank_value *values;
static ipc_voucher_attr_control_t control;
/* Read-only diagnostic counters: all updates occur under bank_lock. */
uint64_t xsim_bank_created_values,xsim_bank_released_values,xsim_bank_live_values;
static const struct ipc_voucher_attr_manager manager;
static uint32_t pid(task_t task){return dtape_task_for_xnu_task(task)->saved_pid;}
/* The task this thread acts for: the receiver while a voucher is redeemed on
 * a channel worker, which is a kernel thread, and the current task otherwise. */
static task_t acting_task(void)
{
    dtape_thread_t *thread=dtape_thread_for_xnu_thread(current_thread());
    return thread && thread->voucher_receiver ? thread->voucher_receiver : current_task();
}
static void retain_roles(struct xsim_bank_roles *roles)
{
    task_reference(roles->holder);task_reference(roles->merchant);
    task_reference(roles->originator);task_reference(roles->proximate);
}
static void release_roles(struct xsim_bank_roles *roles)
{
    task_deallocate(roles->holder);task_deallocate(roles->merchant);
    task_deallocate(roles->originator);task_deallocate(roles->proximate);
}
static boolean_t snapshot(mach_voucher_attr_value_handle_t handle,struct xsim_bank_roles *roles)
{
    lck_mtx_lock(&bank_lock);
    for(struct xsim_bank_value *value=values;value;value=value->next) {
        if((mach_voucher_attr_value_handle_t)(uintptr_t)value!=handle)continue;
        *roles=(struct xsim_bank_roles){value->holder,value->merchant,value->originator,value->proximate,value->account};
        retain_roles(roles);lck_mtx_unlock(&bank_lock);return TRUE;
    }
    lck_mtx_unlock(&bank_lock);return FALSE;
}
static kern_return_t allocate(struct xsim_bank_roles *roles,mach_voucher_attr_value_handle_t *out)
{
    struct xsim_bank_value *value=kalloc_flags(sizeof(*value),Z_WAITOK|Z_ZERO);
    if(!value)return KERN_RESOURCE_SHORTAGE;
    retain_roles(roles);
    value->holder=roles->holder;value->merchant=roles->merchant;
    value->originator=roles->originator;value->proximate=roles->proximate;value->account=roles->account;
    lck_mtx_lock(&bank_lock);value->next=values;values=value;
    ++xsim_bank_created_values;++xsim_bank_live_values;lck_mtx_unlock(&bank_lock);
    *out=(mach_voucher_attr_value_handle_t)(uintptr_t)value;return KERN_SUCCESS;
}
static kern_return_t release_value(ipc_voucher_attr_manager_t ignored,mach_voucher_attr_key_t key,
                                  mach_voucher_attr_value_handle_t handle,mach_voucher_attr_value_reference_t sync)
{
    (void)ignored;if(key!=MACH_VOUCHER_ATTR_KEY_BANK)return KERN_INVALID_ARGUMENT;
    if(handle<=1)return KERN_SUCCESS; /* defaults/persistent marker have no object */
    lck_mtx_lock(&bank_lock);
    struct xsim_bank_value **link=&values;
    while(*link && (mach_voucher_attr_value_handle_t)(uintptr_t)*link!=handle)link=&(*link)->next;
    /* Each nonpersistent get returns a new made value. COPY shares the
     * genuine voucher cache reference without another manager get. */
    if(!*link || sync!=1){lck_mtx_unlock(&bank_lock);return KERN_FAILURE;}
    struct xsim_bank_value *value=*link;*link=value->next;
    ++xsim_bank_released_values;--xsim_bank_live_values;
    struct xsim_bank_roles roles={value->holder,value->merchant,value->originator,value->proximate,value->account};
    lck_mtx_unlock(&bank_lock);release_roles(&roles);kfree(value,sizeof(*value));return KERN_SUCCESS;
}
static kern_return_t get_value(ipc_voucher_attr_manager_t ignored,mach_voucher_attr_key_t key,
    mach_voucher_attr_recipe_command_t command,mach_voucher_attr_value_handle_array_t previous,
    mach_voucher_attr_value_handle_array_size_t count,mach_voucher_attr_content_t recipe,
    mach_voucher_attr_content_size_t size,mach_voucher_attr_value_handle_t *out,
    mach_voucher_attr_value_flags_t *flags,ipc_voucher_t *voucher)
{
    (void)ignored;(void)recipe;
    if(key!=MACH_VOUCHER_ATTR_KEY_BANK)return KERN_INVALID_ARGUMENT;
    *out=0;*flags=MACH_VOUCHER_ATTR_VALUE_FLAGS_NONE;*voucher=IPC_VOUCHER_NULL;
    if(command==MACH_VOUCHER_ATTR_BANK_MODIFY_PERSONA)return KERN_NOT_SUPPORTED;
    if(size)return KERN_INVALID_ARGUMENT;
    if(command==MACH_VOUCHER_ATTR_BANK_CREATE) {
        *out=1;*flags=MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST;return KERN_SUCCESS;
    }
    if(command!=MACH_VOUCHER_ATTR_SEND_PREPROCESS && command!=MACH_VOUCHER_ATTR_AUTO_REDEEM && command!=MACH_VOUCHER_ATTR_REDEEM)return KERN_INVALID_ARGUMENT;
    task_t current=acting_task();
    if(current==TASK_NULL || current==kernel_task)return KERN_INVALID_TASK;
    for(mach_msg_type_number_t i=0;i<count;i++) {
        mach_voucher_attr_value_handle_t handle=previous[i];
        if(!handle)continue;
        if(handle==1) {
            if(command==MACH_VOUCHER_ATTR_AUTO_REDEEM)continue;
            if(command==MACH_VOUCHER_ATTR_REDEEM){*out=1;*flags=MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST;return KERN_SUCCESS;}
            struct xsim_bank_roles roles={current,current,current,current,FALSE};
            return allocate(&roles,out);
        }
        struct xsim_bank_roles roles;
        if(!snapshot(handle,&roles))return KERN_INVALID_CAPABILITY;
        if(command==MACH_VOUCHER_ATTR_REDEEM) {
            if(roles.merchant!=current){release_roles(&roles);return KERN_INVALID_CAPABILITY;}
            if(!roles.account){release_roles(&roles);*out=1;*flags=MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST;return KERN_SUCCESS;}
            kern_return_t result=allocate(&roles,out);release_roles(&roles);return result;
        }
        if(command==MACH_VOUCHER_ATTR_SEND_PREPROCESS) {
            /* No entitlement/persona backend exists. Preserve the source's
             * conservative non-entitled routing to the actual sender. */
            task_deallocate(roles.merchant);roles.merchant=current;task_reference(current);
            task_deallocate(roles.originator);roles.originator=current;task_reference(current);
            task_deallocate(roles.proximate);roles.proximate=current;task_reference(current);
        }else {
            task_deallocate(roles.merchant);roles.merchant=current;task_reference(current);
        }
        if(roles.holder==current && roles.originator==current && roles.proximate==current) {
            if(command==MACH_VOUCHER_ATTR_AUTO_REDEEM) {
                release_roles(&roles);*out=1;*flags=MACH_VOUCHER_ATTR_VALUE_FLAGS_PERSIST;return KERN_SUCCESS;
            }
            roles.account=FALSE;
        }else roles.account=TRUE;
        kern_return_t result=allocate(&roles,out);release_roles(&roles);return result;
    }
    return KERN_SUCCESS;
}
static kern_return_t content(ipc_voucher_attr_manager_t ignored,mach_voucher_attr_key_t key,
    mach_voucher_attr_value_handle_array_t handles,mach_voucher_attr_value_handle_array_size_t count,
    mach_voucher_attr_recipe_command_t *command,mach_voucher_attr_content_t out,
    mach_voucher_attr_content_size_t *size)
{
    (void)ignored;
    if(key!=MACH_VOUCHER_ATTR_KEY_BANK)return KERN_INVALID_ARGUMENT;
    for(mach_msg_type_number_t i=0;i<count;i++) {
        if(!handles[i])continue;
        struct xsim_bank_roles roles;
        if(handles[i]==1) {
            task_t current=current_task();if(current==TASK_NULL||current==kernel_task)return KERN_INVALID_TASK;
            roles=(struct xsim_bank_roles){current,current,current,current,FALSE};retain_roles(&roles);
        }else if(!snapshot(handles[i],&roles))return KERN_INVALID_CAPABILITY;
        char buffer[MACH_VOUCHER_BANK_CONTENT_SIZE];
        int length=snprintf(buffer,sizeof(buffer),"Bank routing metadata: holder=%u merchant=%u originator=%u proximate=%u; accounting unsupported\n",
                            pid(roles.holder),pid(roles.merchant),pid(roles.originator),pid(roles.proximate));
        release_roles(&roles);
        if(length<0 || length>=(int)sizeof(buffer))return KERN_FAILURE;
        if(*size<(uint32_t)length+1){*size=0;return KERN_NO_SPACE;}
        memcpy(out,buffer,(size_t)length+1);*size=(uint32_t)length+1;*command=MACH_VOUCHER_ATTR_BANK_NULL;return KERN_SUCCESS;
    }
    *size=0;*command=MACH_VOUCHER_ATTR_BANK_NULL;return KERN_SUCCESS;
}
static kern_return_t attr_command(ipc_voucher_attr_manager_t ignored,mach_voucher_attr_key_t key,
    mach_voucher_attr_value_handle_array_t handles,mach_voucher_attr_value_handle_array_size_t count,
    mach_voucher_attr_command_t command,mach_voucher_attr_content_t input,
    mach_voucher_attr_content_size_t input_size,mach_voucher_attr_content_t out,mach_voucher_attr_content_size_t *size)
{
    (void)ignored;(void)input;
    if(key!=MACH_VOUCHER_ATTR_KEY_BANK||input_size)return KERN_INVALID_ARGUMENT;
    if(command!=BANK_ORIGINATOR_PID)return KERN_NOT_SUPPORTED;
    if(*size<sizeof(int32_t)){*size=0;return KERN_NO_SPACE;}
    for(mach_msg_type_number_t i=0;i<count;i++) {
        if(!handles[i])continue;
        struct xsim_bank_roles roles;
        if(handles[i]==1) {
            task_t current=current_task();if(current==TASK_NULL||current==kernel_task)return KERN_INVALID_TASK;
            roles=(struct xsim_bank_roles){current,current,current,current,FALSE};retain_roles(&roles);
        }else if(!snapshot(handles[i],&roles))return KERN_INVALID_CAPABILITY;
        int32_t holder_pid=(int32_t)pid(roles.holder);release_roles(&roles);
        memcpy(out,&holder_pid,sizeof(holder_pid));*size=sizeof(holder_pid);return KERN_SUCCESS;
    }
    *size=0;return KERN_INVALID_VALUE;
}
static void manager_release(ipc_voucher_attr_manager_t ignored){(void)ignored;}
static const struct ipc_voucher_attr_manager manager={
    .ivam_release_value=release_value,.ivam_get_value=get_value,.ivam_extract_content=content,
    .ivam_command=attr_command,.ivam_release=manager_release,
    .ivam_flags=IVAM_FLAGS_SUPPORT_SEND_PREPROCESS|IVAM_FLAGS_SUPPORT_RECEIVE_POSTPROCESS,
};
void xsim_bank_voucher_init(void)
{
    lck_mtx_init(&bank_lock,LCK_GRP_NULL,LCK_ATTR_NULL);
    kern_return_t result=ipc_register_well_known_mach_voucher_attr_manager(&manager,0,MACH_VOUCHER_ATTR_KEY_BANK,&control);
    if(result!=KERN_SUCCESS)panic("xsim BANK manager registration failed: %d",result);
}
