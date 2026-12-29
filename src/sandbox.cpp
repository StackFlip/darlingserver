/* Actual no-profile state for server-created tasks. Apple sandbox.7 says
 * restrictions are installed explicitly and inherited. XNU mac_base.c:1564
 * delegates policy calls; missing policy alone is never an access grant.
 * Unknown imports stay unknown. No profile installation is implemented. */
#include <sandbox_tokens.hpp>
#include <sandbox_token_path.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/registry.hpp>
#include <sys/syscall.h>
#include <sys/random.h>
#include <poll.h>
#include <unistd.h>
#include <cstring>
#include <mutex>
#include <fstream>
#include <sstream>
#include <chrono>
#include "darlingserver/sandbox-subject-trace.hpp"
#include "darlingserver/warning-rate.hpp"
#include "darlingserver/sandbox-call12.hpp"
extern "C" int xsim_startup_audit(void*,uint32_t*,uint32_t*);
namespace {
std::mutex seedLock;
pid_t seedPID = -1;
int seedFD = -1;
uint64_t seedStart = 0;
uint64_t now() {return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();}
bool identity(pid_t pid, uint64_t& start, pid_t& parent) {
 std::ifstream file("/proc/"+std::to_string(pid)+"/stat"); std::string text;
 if (!std::getline(file,text)) return false;
 auto end=text.rfind(')'); if(end==std::string::npos) return false;
 std::istringstream fields(text.substr(end+2)); std::string state, word;
 if(!(fields>>state>>parent) || state=="Z" || state=="X")return false;
 for(int field=5;field<22;field++)if(!(fields>>word))return false;
 return bool(fields>>start) && start;
}
}
void DarlingServer::Process::seedSandboxRoot(pid_t pid) {
 std::lock_guard lock(seedLock);
 if(seedPID!=-1)throw std::runtime_error("Sandbox root already seeded");
 pid_t parent; uint64_t start;
 int fd=syscall(SYS_pidfd_open,pid,0);
 if(fd<0 || !identity(pid,start,parent)) {
  if(fd>=0)close(fd);
  throw std::runtime_error("Cannot retain actual Sandbox root lifetime");
 }
 seedPID=pid;seedFD=fd;seedStart=start;
}
void DarlingServer::Process::_publishSandbox() {
 const char* trace=getenv("XSIM_SANDBOX_SUBJECT_TRACE");
 dtape_sq_sandbox(_dtapeTask,_sandboxNone && !_dead && !_pendingReplacement,trace && *trace);
}
void DarlingServer::Process::_initializeSandboxRoot() {
 std::lock_guard lock(seedLock);
 if(_pid!=seedPID || seedFD<0)return;
 uint64_t start=0;pid_t parent=0;struct pollfd fd={seedFD,POLLIN,0};
 if(poll(&fd,1,0)==0 && identity(_pid,start,parent) && start==seedStart)
  _sandboxNone=true;
 _publishSandbox();
 close(seedFD);seedFD=-1; // one actual root, never a later import
}
void DarlingServer::Call::Sandbox::processCall() {
 processSandbox(*this,false);
}

bool DarlingServer::Call::processSandbox(Sandbox& call,bool tryOnly) {
 const auto& _body=call._body;
 const auto& _header=call._header;
 const auto& _thread=call._thread;
 if(tryOnly && (_body.operation!=0 || _body.request!=2 || getenv("XSIM_SANDBOX_SUBJECT_TRACE")))return false;
 auto thread=_thread.lock();auto process=thread?thread->process():nullptr;
 XsimSandboxTrace::Transaction diagnostic(_body.operation, _body.request, _body.policy, _body.address,
  _header.pid, _header.tid, process?process->id():0, thread?thread->id():0);
 if(int error=diagnostic.takeInitializationError()) {
  static DarlingServer::Log log("sandbox-subject");
  log.error()<<"XSIM_SANDBOX_SUBJECT_TRACE initialization failed: Linux errno "<<error<<"; diagnostic unavailable"<<log.endLog;
 }
 auto send=[&](int code,uint64_t value){call._sendReply(code,value);diagnostic.replied(code,value);};
 if(!process || process->nsid()!=_header.pid){send(-3,0);return true;}
 int code=-78;uint64_t value=0;
 if(_body.operation==0) {
  std::shared_lock lock(process->_rwlock,std::defer_lock);
  if(tryOnly) {
   if(!lock.try_lock())return false;
  } else lock.lock();
  if(process->_dead || process->_pendingReplacement || !process->_dtapeTask){send(-3,0);return true;}
  auto read=[&](uint64_t address,void* data,size_t count){return process->_readOrWriteMemory(false,address,data,count,nullptr,true);};
  auto string=[&](uint64_t address,std::string& output,size_t limit,bool quiet=false){
   if(!address)return -14;
   output.clear();
   size_t i=0;
   while(i<limit) {
    if(address+i<address)return -14;
    size_t pageRem=4096-((address+i)&4095);
    size_t want=limit-i;
    if(want>256)want=256;
    if(want>pageRem)want=pageRem;
    char buf[256];
    if(!process->_readOrWriteMemory(false,address+i,buf,want,nullptr,true,quiet))return -14;
    if(const void* nul=memchr(buf,0,want)) {
     output.append(buf,static_cast<const char*>(nul)-buf);
     return 0;
    }
    output.append(buf,want);
    i+=want;
   }
   return -63;
  };
  struct PassthroughArguments {uint64_t descriptor, mode;} arguments{};
  static_assert(sizeof(arguments)==16);
  const bool call12=_body.request==12;
  xsim_credential_subject subject{};
  int subjectStatus=-45, payloadStatus=-1;
  bool registered=thread && thread->nsid()==_header.tid && thread->process()==process;
  if(call12) {
   // One copy supplies both authorization and the optional diagnostic.
   bool copied=process->_readOrWriteMemory(false,_body.address,&arguments,sizeof(arguments),nullptr,true,true);
   payloadStatus=copied?0:-14;
   if(registered) subjectStatus=xsim_credential_subject_capture(process->_dtapeTask,thread->_dtapeThread,&subject);
   if(!subjectStatus && (subject.thread_id!=_header.tid || subject.pid!=_header.pid)) subjectStatus=-45;
  }
  if(diagnostic.active()) {
   auto& d=diagnostic.data;
   d.process_birth=process->_watchBirthSequence;d.sandbox_generation=process->_sandboxGeneration;
   d.sandbox_none=process->_sandboxNone;
   d.subject_status=subjectStatus;d.payload_status=payloadStatus;
   if(!registered) d.failures|=XsimSandboxTrace::Registration;
   if(subjectStatus) d.failures|=XsimSandboxTrace::Subject;
   else {
    d.selected=subject.selected;d.credential_version=subject.version;
    d.subject_tid=subject.thread_id;d.subject_pid=subject.pid;d.task_generation=subject.generation;
    d.subject=subject.subject;d.process=subject.process;
   }
   if(payloadStatus) d.failures|=XsimSandboxTrace::Payload;
   else memcpy(d.payload,&arguments,sizeof(arguments));
  }
  std::string policy;code=string(_body.policy,policy,64);
  if(diagnostic.active()) {
   diagnostic.data.policy_status=code?code:(policy=="Sandbox"?0:-78);
   if(diagnostic.data.policy_status) diagnostic.data.failures|=XsimSandboxTrace::Policy;
  }
  if(!code && policy=="Sandbox" && call12) {
   using namespace XsimSandboxCall12;
   if(payloadStatus) {send(-14,0);return true;}
   if(arguments.descriptor>INT32_MAX || (arguments.mode & ~uint64_t(0x107))) {send(-22,0);return true;}
   // Other valid modes retain the truthful unsupported result.
   if(arguments.mode!=0x102) {send(-78,0);return true;}
   if(subjectStatus || !registered || !process->_sandboxNone) {send(-45,0);return true;}
   XsimSandboxTrace::Record lifetime{};
   lifetime.header_pid=_header.pid;lifetime.header_tid=_header.tid;
   lifetime.linux_pid=process->id();lifetime.linux_tid=thread->id();
   if(!XsimSandboxTrace::identity(lifetime,false) || process->_execWitness.checkLifetime()) {send(-3,0);return true;}
   Descriptor pidfd(syscall(SYS_pidfd_open,process->id(),0));
   if(pidfd.get()<0) {send(error(errno),0);return true;}
   // The old retained witness excludes PID reuse around this new pidfd.
   if(process->_execWitness.checkLifetime()) {send(-3,0);return true;}
   Descriptor selected(syscall(SYS_pidfd_getfd,pidfd.get(),int(arguments.descriptor),0));
   if(selected.get()<0) {send(error(errno),0);return true;}
   int parentFD=-1;
   code=retainParent(selected.get(),parentFD);
   Descriptor parent(parentFD);
   // The parent authorization uses the credential the process's file
   // operations actually use, its Linux thread credential read through
   // the server's process identity, not the Darwin subject (sandbox-call12.hpp).
   if(!code) code=authorizeParent(parent.get(),process->id(),thread->id());
   xsim_credential_subject after{};
   int afterStatus=xsim_credential_subject_capture(process->_dtapeTask,thread->_dtapeThread,&after);
   if(process->_execWitness.checkLifetime() || !XsimSandboxTrace::identity(lifetime,true)) code=-3;
   else if(afterStatus || after.thread_id!=subject.thread_id || after.pid!=subject.pid ||
           after.generation!=subject.generation || after.version!=subject.version) code=-35;
   send(code,0);return true;
  }
  if(!code && policy=="Sandbox" && _body.request>=5 && _body.request<=7) {
   using namespace XsimTokens;
   static DarlingServer::Log tokenLog("sandbox-token");
#ifdef XSIM_TOKEN_PUBLISH
   const bool publish=true;
#else
   const bool publish=false;
#endif
   auto ident=[](const std::shared_ptr<Process>& p) {
    auto id=p->_startupIdentityLocked();
    return Identity{p->_watchBirthSequence,p->_sandboxGeneration,id.task,id.auditPid,id.auditVersion};
   };
   if(!registered){send(-3,0);return true;}
   auto owner=ident(process);
   auto copy=[&](uint64_t at,const void* bytes,size_t size) {
    return outputShape(at,size) && process->_readOrWriteMemory(true,at,const_cast<void*>(bytes),size,nullptr,true);
   };
   int result=-14;std::string klass,path;uint64_t flags=0,targetPid=0,targetVersion=0;
   int authorityBit=-1;Seen seen;Refusal refusal;
   if(_body.request==5) {
    IssueWire w{};
    if(read(_body.address,&w,sizeof(w))) {
     tokenLog.debug()<<"XSIM_TOKEN_WIRE call=5 bytes=56 class_ptr="<<w.klass<<" type="<<w.type<<" path_ptr="<<w.path
       <<" flags="<<w.flags<<" output="<<w.output<<" pid="<<w.pid<<" version="<<w.version<<tokenLog.endLog;
     flags=w.flags;targetPid=w.pid;targetVersion=w.version;
     result=string(w.klass,klass,256);
     bool machClass=isMachServiceClass(klass);
     bool iokitClass=isIokitClass(klass);
     bool tccClass=isTccServiceClass(klass);
     bool genericTcc=(tccClass && w.type==3);
     uint64_t tbits=flags&0x30000ULL;
     bool targeted=(tbits==0x10000ULL || tbits==0x30000ULL);
     bool auditTargeted=(tbits==0x30000ULL);
     bool typeOk=machClass ? (w.type==1)
                 : iokitClass ? (w.type==2)
                 : tccClass ? (w.type==0 || w.type==3)
                 : (w.type==0);
     if(!result && (!typeOk || !validFlags(flags,targeted) ||
          (!targeted && (w.pid||w.version)) ||
          (targeted && (!w.pid||w.pid>INT32_MAX||(!auditTargeted && w.version)||w.version>UINT32_MAX))))result=-13;
     if(!result) {
      if(genericTcc && w.path==0) {
       path.clear();
      } else {
       result=string(w.path,path,4096);
      }
     }
     Identity target{};std::shared_ptr<Process> targetProcess;
     std::shared_lock<std::shared_mutex> targetLock;
     if(!result && targeted) {
      auto found=processRegistry().lookupEntryByNSID(w.pid);targetProcess=found?*found:nullptr;
      if(!targetProcess)result=-3;
      else {
       if(targetProcess!=process)targetLock=std::shared_lock<std::shared_mutex>(targetProcess->_rwlock);
       target=ident(targetProcess);
       if(targetProcess->_dead||targetProcess->_pendingReplacement||target.pid!=w.pid||(auditTargeted && target.version!=w.version))result=-3;
      }
     }
     std::string normalized;
     if(!result) {
      if(genericTcc && path.empty()) {
       normalized.clear();
      } else if(machClass || iokitClass) {
       if(path.empty() || path.find('/')!=std::string::npos)result=-13;
       else normalized=path;
      } else {
       bool needWrite=(klass=="com.apple.app-sandbox.read-write");
       result=authorizePath(process->id(),thread->id(),process->_cachedVchrootPath,path,normalized,needWrite);
      }
     }
     // This checks the verified record, independently of its publication selector.
     // Replace this authority rule with authenticated entitlement policy later.
     bool authority=anyoneMayIssue(klass) || process->_catalogMain.current(process->_startupIdentityLocked(),Xsim::SignatureCatalog::get().generation)!=nullptr;
     authorityBit=authority;
     if(!result)result=Service::get().issue(owner,target,targeted,klass,normalized,flags,now(),authority,
       [&](const std::string& token){return !publish || copy(w.output,token.c_str(),token.size()+1);},&refusal);
    }
   } else if(_body.request==6) {
    ConsumeWire w{};std::string token;
    if(read(_body.address,&w,sizeof(w))) {
     tokenLog.debug()<<"XSIM_TOKEN_WIRE call=6 bytes=24 length="<<w.length<<" output="<<w.output<<tokenLog.endLog;
     if(w.length<2 || w.length>0x800)result=-22;
     else {
      token.resize(w.length);
      if(!read(w.token,token.data(),token.size()))result=-14;
      else if(token.back()!=0 || token.find('\0')!=token.size()-1)result=-22;
      else {token.pop_back();result=Service::get().consume(owner,token,now(),[&](uint64_t handle){return !publish || copy(w.output,&handle,8);},&seen,&refusal);
       klass=seen.klass;path=seen.path;}
     }
    }
   } else {
    ReleaseWire w{};
    if(read(_body.address,&w,sizeof(w))) {
     tokenLog.debug()<<"XSIM_TOKEN_WIRE call=7 bytes=24 handle="<<w.handle<<" reserved="<<w.reserved1<<":"<<w.reserved2<<tokenLog.endLog;
     result=(w.reserved1||w.reserved2)?-22:Service::get().release(owner,w.handle,&seen);
     klass=seen.klass;path=seen.path;
    }
   }
   auto logToken=[&](DarlingServer::Log::Stream&& stream) {
    stream<<"XSIM_TOKEN call="<<_body.request<<" pid="<<process->nsid()<<" birth="<<owner.birth
      <<" generation="<<owner.generation<<" class="<<klass<<" path="<<path<<" flags="<<flags
      <<" target="<<targetPid<<":"<<targetVersion<<" predicted="<<result<<" publish="<<publish
      <<" authority="<<authorityBit<<" handle="<<seen.handle<<tokenLog.endLog;
   };
   if(result==-12 && refusal.reason) {
    // Keep quota storms bounded and separate from ordinary token warnings.
    // A service refusal needs no guest strings or token bytes.
    static XsimWarningRate issueRate,consumeRate;
    const bool issue=_body.request==5;
    unsigned bucket=!strcmp(refusal.reason,"quota_total") ? 0 :
                    !strncmp(refusal.reason,"quota_",6) ? 1 : 2;
    uint64_t count=(issue?issueRate:consumeRate).count(process,bucket);
    if(XsimWarningRate::emit(count))
     tokenLog.error()<<"XSIM_TOKEN call="<<_body.request<<" pid="<<process->nsid()<<" birth="<<owner.birth
       <<" generation="<<owner.generation<<" predicted="<<result<<" publish="<<publish
       <<" reason="<<refusal.reason<<(issue?" issuer_count=":" owner_count=")<<refusal.count
       <<" total_count="<<refusal.total<<" occurrences="<<count<<tokenLog.endLog;
   } else if(result!=0 || authorityBit==0) {
    static XsimWarningRate tokenRate;
    if(tokenLog.isEnabled(Log::Type::Warning) && XsimWarningRate::emit(tokenRate.count(process,_body.request-5)))
     logToken(tokenLog.warning());
   }
   else logToken(tokenLog.debug());
   send(publish?result:-78,0);return true;
  }
  if(!code && (policy!="Sandbox" || _body.request!=2))code=-78;
  struct Header {uint64_t result,pid,operation,filter,argument;uint8_t flags,reserved[7];} header{};
  static_assert(sizeof(header)==48);
  if(!code && !read(_body.address,&header,sizeof(header)))code=-14;
  /* The original library marshals sandbox_check and sandbox_check_by_audit_
   * token as the same call 2 (libsystem_sandbox b9728e96; read-only
   * disassembly, confirmed by this round's recorded wire bytes): a 0x38-byte
   * request whose control word at +0x28 carries the internal flags in its
   * low byte and the audit-token subject marker 0x40000000 in bit 30, whose
   * word at +0x2c stays zero, and whose audit pidversion sits at +0x30. The
   * PID variant writes only the flags byte there and never writes +0x30, so
   * its wire contract is unchanged and nothing past the 48 copied bytes is
   * read for it. */
  // SANDBOX_CHECK_POSIX_READABLE and _WRITEABLE also ask for the permission bits
  // of a file. nsurlsessiond checks with it that an app may have its download.
  constexpr uint8_t posixReadable=0x20,posixWriteable=0x40,posixFlags=posixReadable|posixWriteable;
  uint32_t control=0;
  uint32_t subjectVersion=0;
  bool auditSubject=false;
  if(!code) {
   control=uint32_t(header.flags)|(uint32_t(header.reserved[0])<<8)|
    (uint32_t(header.reserved[1])<<16)|(uint32_t(header.reserved[2])<<24);
   const uint32_t trailing=uint32_t(header.reserved[3])|(uint32_t(header.reserved[4])<<8)|
    (uint32_t(header.reserved[5])<<16)|(uint32_t(header.reserved[6])<<24);
   const uint32_t subjectType=control&0xffffff00u;
   if(trailing || (header.flags&~(0x1fu|posixFlags)))code=-78;
   else if(subjectType==0) {
    if(header.pid==0 || header.pid>INT32_MAX)code=-78;
   } else if(subjectType==0x40000000u) {
    auditSubject=true;
    if(header.pid==0 || header.pid>INT32_MAX)code=-78;
    else if(_body.address>UINT64_MAX-52)code=-14;
    else if(!read(_body.address+48,&subjectVersion,4))code=-14;
   } else code=-78;
  }
  if(!code && !process->_sandboxNone)code=-45;
  std::shared_ptr<Process> subjectProcess;
  std::shared_lock<std::shared_mutex> subjectLock;
  if(!code) {
   /* Resolve either a PID or audit-token subject against a registered
    * Process. Both requester and resolved subject must carry verified
    * unconfined _sandboxNone state; an unregistered, dead, replaced, or
    * version-mismatched subject returns -ESRCH (-3), while a resolved task
    * without _sandboxNone keeps truthful EOPNOTSUPP -45. */
   auto resolve=[&](const std::shared_ptr<Process>& candidate)->int {
    if(!candidate || candidate->_dead || candidate->_pendingReplacement || !candidate->_dtapeTask)return -3;
    if(auditSubject) {
     uint32_t auditPid=0,auditVersion=0;
     if(xsim_startup_audit(candidate->_dtapeTask,&auditPid,&auditVersion))return -3;
     if(auditPid!=uint32_t(header.pid) || auditVersion!=subjectVersion)return -3;
    }
    if(!candidate->_sandboxNone)return -45;
    return 0;
   };
   if(!auditSubject && header.pid==uint64_t(int64_t(process->nsid()))) {
    subjectProcess=process;
    code=resolve(process);
   } else {
    // Cross-process lookup and audit validation can acquire additional locks.
    if(tryOnly)return false;
    auto found=processRegistry().lookupEntryByNSID(static_cast<Process::ID>(uint32_t(header.pid)));
    subjectProcess=found?*found:nullptr;
    if(!subjectProcess)code=-3;
    else if(subjectProcess==process)code=resolve(process);
    else {
     subjectLock=std::shared_lock<std::shared_mutex>(subjectProcess->_rwlock);
     code=resolve(subjectProcess);
    }
   }
  }
  std::string checkedOp,checkedArg;
  if(!code) {
   auto isAllowedUnconfinedOp=[](const std::string& op)->bool {
    if(op=="mach-task-name" || op=="mach-lookup" || op=="ipc-posix-shm*" || op.rfind("ipc-posix-shm-",0)==0)
     return true;
    if(op=="file-read*" || op=="file-read-data" || op=="file-read-metadata" || op=="file-read-xattr" ||
       op=="file-write*" || op=="file-write-data" || op=="file-write-create" || op=="file-write-mode" ||
       op=="file-write-unlink" || op=="file-write-xattr" || op=="file-map-executable" || op=="file-ioctl")
     return true;
    if(op=="user-preference-read" || op=="user-preference-write" ||
       op=="process-info*" || op=="process-info-pidinfo" || op=="process-info-codesignature" ||
       op=="process-info-rusage" || op=="distributed-notification-post" ||
       op=="iokit-open*" || op=="iokit-open-user-client" || op=="iokit-get-properties" ||
       op=="network-outbound" || op=="network-inbound" || op=="sysctl-read" ||
       op=="syscall-unix" || op=="dynamic-code-generation" || op=="mach-register" ||
       op=="lsopen")
     return true;
    return false;
   };
   if(!header.operation) {
    /* Null-operation "is sandboxed" query. */
    if(header.filter || header.argument)code=-78;
   } else {
    code=string(header.operation,checkedOp,64);
    if(code==-63)code=-78;
    if(!code && !isAllowedUnconfinedOp(checkedOp))code=-78;
    if(!code) {
     if(header.filter==0) {
      if(header.argument)code=-78;
     } else if(header.filter==1 || header.filter==5 || header.filter==6 || header.filter==7 ||
               header.filter==0x13 || header.filter==0x19 || header.filter==0x1b || header.filter==0x1c ||
               header.filter==0x21 || header.filter==0x22 || header.filter==0x2d || header.filter==0x32 ||
               header.filter==0x45) {
      const size_t maxArgLen=(header.filter==6 || header.filter==7)?1024:
       ((header.filter==1 || header.filter==0x1c || header.filter==0x2d)?4096:256);
      code=string(header.argument,checkedArg,maxArgLen);
      if(code==-63)code=-78;
      if(!code && checkedArg.empty())code=-78;
     } else if(header.filter==65) {
      if(checkedOp!="syscall-unix" || header.argument>UINT32_MAX)code=-78;
     } else if(header.filter==0xf0) {
      if(header.argument>INT32_MAX)code=-78;
     } else {
      code=-78;
     }
    }
   }
  }
  bool denied=false;
  if(!code && (header.flags&posixFlags)) {
   if(tryOnly)return false; // reads directories
   if(header.filter!=1 || checkedOp.compare(0,5,"file-"))code=-78;
   else {
    const int answer=XsimTokens::checkPathPermission(subjectProcess->id(),subjectProcess->id(),subjectProcess->_cachedVchrootPath,
     checkedArg,header.flags&posixWriteable);
    if(answer<0)code=-78;
    else denied=answer!=0;
   }
  }
  // Restrict this first backend to aligned scalar copyout, which cannot span
  // a page. Invalid addresses use the same exact-copy primitive as fileports.
  if(!code && (!header.result || header.result>UINT64_MAX-7))code=-14;
  if(!code && (header.result&7))code=-45;
  if(!code) {
   uint64_t result=denied;
   if(!process->_readOrWriteMemory(true,header.result,&result,sizeof(result),nullptr,true))code=-14;
   else value=!denied;
  }
  if((code==-45 || code==-78) && policy=="Sandbox" && _body.request==2) {
   static DarlingServer::Log checkLog("sandbox-check");
   static XsimWarningRate checkRate;
   if(checkLog.isEnabled(Log::Type::Warning) && XsimWarningRate::emit(checkRate.count(process,code==-45))) {
    if(checkedOp.empty() && header.operation>=0x10000ULL) {
     std::string tmp;if(!string(header.operation,tmp,64,true))checkedOp=tmp;
    }
    if(checkedArg.empty() && header.argument>=0x10000ULL) {
     std::string tmp;if(!string(header.argument,tmp,256,true))checkedArg=tmp;
    }
    checkLog.warning()<<"XSIM_SANDBOX_CHECK_FAIL pid="<<process->nsid()
     <<" code="<<code<<" subject="<<header.pid
     <<" audit="<<(auditSubject?1:0)<<" op="<<checkedOp
     <<" filter="<<header.filter<<" flags=0x"<<std::hex<<uint32_t(header.flags)
     <<" control=0x"<<control<<std::dec
     <<" arg="<<checkedArg<<checkLog.endLog;
   }
  }
 } else if(_body.operation==1) {
  std::unique_lock lock(process->_rwlock);
  if(process->_dead || process->_pendingReplacement)code=-3;
  else if(!process->_sandboxNone)code=0; // no capability, normal fork still works
  else {
   for(auto it=process->_sandboxForks.begin();it!=process->_sandboxForks.end();) {
    auto child=it->second.child.lock();
    if(it->second.expires<=now() || (it->second.bound && (!child || child->isDead())))it=process->_sandboxForks.erase(it);
    else ++it;
   }
   if(process->_sandboxForks.size()>=32){send(-12,0);return true;}
   uint64_t token=0;
   if(getrandom(&token,sizeof(token),0)!=sizeof(token) || !token)code=-12;
   else {
    Process::SandboxFork fork;
    fork.parentGeneration=process->_sandboxGeneration;fork.expires=now()+5000;
    fork.bornAfter=Process::_watchBirthCounter.load();
    if(!process->_sandboxForks.emplace(token,fork).second)code=-12;
    else {code=0;value=token;}
   }
  }
 } else if(_body.operation==2) {
  auto found=processRegistry().lookupEntryByNSID(_body.child_pid);
  auto child=found?*found:nullptr;
  if(!child){send(-3,0);return true;}
  if(child==process || child->parentProcess()!=process){send(-45,0);return true;}
  std::unique_lock parentLock(process->_rwlock);std::unique_lock childLock(child->_rwlock);
  auto it=process->_sandboxForks.find(_body.token);
  if(it==process->_sandboxForks.end())code=-45;
  else if(process->_dead || !process->_sandboxNone || process->_pendingReplacement || child->_dead || child->_pendingReplacement ||
          it->second.parentGeneration!=process->_sandboxGeneration || child->_watchBirthSequence<=it->second.bornAfter || it->second.bound || it->second.expires<=now())code=-45;
  else {
   uint64_t start;pid_t parent;
   if(!identity(child->id(),start,parent) || parent!=process->id())code=-45;
   else {
    it->second.bound=true;it->second.child=child;it->second.childGeneration=child->_sandboxGeneration;code=0;
    // The child has the parent's state from here on, not only after its own request (operation 3): the parent
    // returns from fork() first and may signal the child at once, or be gone before the child asks.
    child->_sandboxNone=true;child->_publishSandbox();
   }
  }
 } else if(_body.operation==3) {
  auto parent=process->parentProcess();
  if(!parent || parent==process){send(-45,0);return true;}
  std::unique_lock parentLock(parent->_rwlock);std::unique_lock childLock(process->_rwlock);
  auto it=parent->_sandboxForks.find(_body.token);
  if(it==parent->_sandboxForks.end())code=-45;
  else {
   uint64_t start;pid_t actualParent;
   if(parent->_dead || !parent->_sandboxNone || parent->_pendingReplacement || process->_dead || process->_pendingReplacement ||
      it->second.parentGeneration!=parent->_sandboxGeneration || !it->second.bound || it->second.expires<=now() || it->second.child.lock()!=process ||
      it->second.childGeneration!=process->_sandboxGeneration || !identity(process->id(),start,actualParent) || actualParent!=parent->id())code=-45;
   else {process->_sandboxNone=true;process->_publishSandbox();code=0;value=1;}
   parent->_sandboxForks.erase(it); // either consume or reject, never reuse
  }
 } else if(_body.operation==4) {
  std::unique_lock lock(process->_rwlock);
  process->_sandboxForks.erase(_body.token);code=0;
 }
 send(code,value);
 return true;
}
