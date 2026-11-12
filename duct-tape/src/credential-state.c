/* Actual emulated Darwin credential transitions. Caller privilege is the
 * current effective UID; failed operations preserve the complete old state.
 * Group semantics follow xnu-12377.1.9 bsd/kern/kern_credential.c. */
#include <xsim-credentials.h>
#include <string.h>
static int set_ids(uint32_t ids[3],uint32_t operation,uint32_t first,uint32_t second,int privileged)
{
    uint32_t real=ids[XSIM_REAL_ID],effective=ids[XSIM_EFFECTIVE_ID],saved=ids[XSIM_SAVED_ID];
    const uint32_t none=XSIM_KAUTH_UID_NONE; /* UID/GID NONE have equal bits. */
    uint32_t requested_real=first,requested_effective=second;
    switch(operation) {
    case XSIM_SETUID:case XSIM_SETGID:
        /* kern_prot.c:726-755,974-989: permission precedes the model's
         * KAUTH no-change handling. UINT32_MAX is an ordinary ID here. */
        if(!privileged&&first!=real&&first!=saved)return -1;
        if(first==none)break;
        if(privileged)real=effective=saved=first;
        else effective=first;
        break;
    case XSIM_SETEUID:case XSIM_SETEGID:
        /* kern_prot.c:805-812,1038-1046: unlike setreuid/setregid,
         * these APIs do not translate -1 to KAUTH_*_NONE. */
        if(!privileged&&first!=real&&first!=saved)return -1;
        if(first!=none)effective=first;
        break;
    case XSIM_SETREUID:case XSIM_SETREGID:
        /* kern_prot.c:861-915,1098-1151 translate conventional -1 only
         * in the two-ID APIs. Their KAUTH sentinel also skips an ID. */
        if(first==UINT32_MAX)first=none;
        if(second==UINT32_MAX)second=none;
        if(first!=none&&!privileged&&first!=real&&first!=effective&&first!=saved)return -1;
        if(second!=none&&!privileged&&second!=real&&second!=effective&&second!=saved)return -1;
        /* Pinned Darwin setreuid/setregid preserve the saved ID when either
         * requested ID equals it; otherwise it becomes the new effective ID. */
        if(operation==XSIM_SETREGID){requested_real=first;requested_effective=second;}
        if(saved!=requested_real&&saved!=requested_effective)saved=second==none?effective:second;
        if(first!=none)real=first;
        if(second!=none)effective=second;
        break;
    default:return -45;
    }
    ids[XSIM_REAL_ID]=real;ids[XSIM_EFFECTIVE_ID]=effective;ids[XSIM_SAVED_ID]=saved;
    return 0;
}
/* kauth_cred_change_egid (kern_credential.c:1865-1918): the effective GID is
 * groups[0]; finding the new GID later in the list swaps it with the old one.
 * Displacement opts out of memberd (kern_credential.c:4075-4079). An unknown
 * list cannot show displacement, so it and its membership stay unknown. */
static void change_egid(struct xsim_credentials *state,uint32_t egid)
{
    if(!state->ngroups)return;
    int displaced=1;
    for(uint32_t i=1;i<state->ngroups;i++)
        if(state->groups[i]==egid){state->groups[i]=state->groups[0];displaced=0;break;}
    state->groups[0]=egid;
    if(displaced){state->flags|=XSIM_CRED_NOMEMBERD|XSIM_CRED_MEMBERSHIP_KNOWN;state->gmuid=XSIM_KAUTH_UID_NONE;}
}
static int same_groups(const struct xsim_credentials *a,const struct xsim_credentials *b)
{
    return a->ngroups==b->ngroups&&a->gmuid==b->gmuid&&a->flags==b->flags&&
        !memcmp(a->groups,b->groups,sizeof(a->groups));
}
int xsim_credentials_apply(struct xsim_credentials *state,uint32_t operation,uint32_t first,uint32_t second,uint32_t *value)
{
    if(!state||!value)return -22;
    if(state->flags&XSIM_CRED_FORK_UNRESOLVED)return -45;
    *value=0;
    switch(operation) {
    case XSIM_GETUID:*value=state->uid[XSIM_REAL_ID];return 0;
    case XSIM_GETEUID:*value=state->uid[XSIM_EFFECTIVE_ID];return 0;
    case XSIM_GETGID:*value=state->gid[XSIM_REAL_ID];return 0;
    case XSIM_GETEGID:*value=state->gid[XSIM_EFFECTIVE_ID];return 0;
    default:break;
    }
    struct xsim_credentials next=*state;
    int group=operation==XSIM_SETGID||operation==XSIM_SETEGID||operation==XSIM_SETREGID;
    uint32_t *ids=group?next.gid:next.uid;
    int result=set_ids(ids,operation,first,second,state->uid[XSIM_EFFECTIVE_ID]==0);
    if(result)return result;
    if(group&&next.gid[XSIM_EFFECTIVE_ID]!=state->gid[XSIM_EFFECTIVE_ID])change_egid(&next,next.gid[XSIM_EFFECTIVE_ID]);
    /* setuid (kern_prot.c:750-752) records the new UID for group membership
     * unless memberd was opted out; seteuid and setreuid keep it. */
    if(operation==XSIM_SETUID&&(next.flags&XSIM_CRED_MEMBERSHIP_KNOWN)&&!(next.flags&XSIM_CRED_NOMEMBERD)) {
        next.gmuid=first;
        if(first==XSIM_KAUTH_UID_NONE)next.flags|=XSIM_CRED_NOMEMBERD;
    }
    /* kauth_cred_proc_update (kern_credential.c:3937-3965) sets P_SUGID
     * only when deriving a different credential, including saved-ID changes. */
    for(unsigned i=0;i<3;i++)if(next.uid[i]!=state->uid[i]||next.gid[i]!=state->gid[i])next.changed=1;
    if(!same_groups(&next,state))next.changed=1;
    *state=next;
    return 0;
}
/* setgroups_internal (kern_prot.c:1355-1394) after its caller checked the
 * count, copied the list and checked privilege. No groups means [0], so the
 * effective GID becomes 0. kauth_cred_model_setgroups (kern_credential.c:
 * 4134-4164) records gmuid; KAUTH_UID_NONE opts out of memberd. Returns 1
 * when the credential changed. */
int xsim_credentials_setgroups(struct xsim_credentials *state,uint32_t count,const uint32_t *groups,uint32_t gmuid,uint32_t origin)
{
    if(count>XSIM_NGROUPS)return -22;
    struct xsim_credentials next=*state;
    memset(next.groups,0,sizeof(next.groups));
    if(count)memcpy(next.groups,groups,count*sizeof(*groups));
    else count=1;
    next.ngroups=count;
    next.gid[XSIM_EFFECTIVE_ID]=next.groups[0];
    next.gmuid=gmuid;
    next.flags=(next.flags&~XSIM_CRED_NOMEMBERD)|XSIM_CRED_MEMBERSHIP_KNOWN|(gmuid==XSIM_KAUTH_UID_NONE?XSIM_CRED_NOMEMBERD:0);
    next.group_origin=origin;
    int changed=!same_groups(&next,state)||next.gid[XSIM_EFFECTIVE_ID]!=state->gid[XSIM_EFFECTIVE_ID];
    if(changed)next.changed=1;
    *state=next;
    return changed;
}
/* kauth_cred_model_setuidgid (kern_credential.c:4256-4284) for settid: one
 * UID and one GID in every slot, the GID as the only group, and the model's
 * memberd opt-out. The process P_SUGID flag is not part of this credential. */
void xsim_credentials_setuidgid(struct xsim_credentials *out,const struct xsim_credentials *model,uint32_t uid,uint32_t gid)
{
    memset(out,0,sizeof(*out));
    for(unsigned i=0;i<3;i++){out->uid[i]=uid;out->gid[i]=gid;}
    out->ngroups=1;out->groups[0]=gid;
    out->group_origin=XSIM_GROUPS_SETTID;
    out->gmuid=XSIM_KAUTH_UID_NONE;
    if(model->flags&XSIM_CRED_MEMBERSHIP_KNOWN) {
        out->flags=XSIM_CRED_MEMBERSHIP_KNOWN|(model->flags&XSIM_CRED_NOMEMBERD);
        if(!(model->flags&XSIM_CRED_NOMEMBERD))out->gmuid=uid;
    }
}
void xsim_credentials_exec(struct xsim_credentials *state)
{
    state->uid[XSIM_SAVED_ID]=state->uid[XSIM_EFFECTIVE_ID];
    state->gid[XSIM_SAVED_ID]=state->gid[XSIM_EFFECTIVE_ID];
    state->changed=0;
}
