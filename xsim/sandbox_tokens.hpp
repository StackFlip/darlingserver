/* Compatibility token accounting only. No filesystem sandbox is enforced.
 * These are our records, not Apple-authenticated tokens or entitlements.
 * Issuance authority is supplied by the catalog/path adapter; replace it with
 * entitlement authorization when authenticated entitlements are served.
 * Classes: only those measured being requested in a boot. system-group was
 * measured first; system-container was measured (containermanagerd_system
 * for lsd's data container, shadow lifetime 2026-11-17 r1) and is the one
 * further class the owner's issuing rule names.
 */
#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <sys/random.h>
#include <tuple>

namespace XsimTokens {
struct Identity {
 uint64_t birth=0, generation=0, task=0, pid=0, version=0;
 auto key() const {return std::tie(birth,generation,task,pid,version);}
 bool operator==(const Identity& b) const {return key()==b.key();}
 bool operator<(const Identity& b) const {return key()<b.key();}
};
struct IssueWire {uint64_t klass,type,path,flags,output,pid,version;};
struct ConsumeWire {uint64_t token,length,output;};
struct ReleaseWire {uint64_t handle,reserved1,reserved2;};
static_assert(sizeof(IssueWire)==56 && offsetof(IssueWire,output)==32 && offsetof(IssueWire,version)==48);
static_assert(sizeof(ConsumeWire)==24 && offsetof(ConsumeWire,output)==16 && sizeof(ReleaseWire)==24);
inline bool outputShape(uint64_t at,size_t size) {
 return at && at<=UINT64_MAX-size && size<=4096 && (at&4095)+size<=4096;
}
inline bool isMachServiceClass(const std::string& klass) {
 return klass=="com.apple.pluginkit.plugin-service" ||
        klass=="com.apple.webkit.extension.mach";
}
inline bool isIokitClass(const std::string& klass) {
 return klass=="com.apple.webkit.extension.iokit";
}
inline bool isTccServiceClass(const std::string& klass) {
 static constexpr const char kPrefix[]="com.apple.tcc.kTCCService";
 constexpr size_t kPrefixLen=sizeof(kPrefix)-1;
 if(klass.size()<=kPrefixLen || klass.compare(0,kPrefixLen,kPrefix)!=0) return false;
 for(size_t i=kPrefixLen;i<klass.size();++i) {
  unsigned char c=static_cast<unsigned char>(klass[i]);
  bool ok=(c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-';
  if(!ok) return false;
 }
 return true;
}
inline bool supportedClass(const std::string& klass) {
 return klass=="com.apple.sandbox.system-group" ||
        klass=="com.apple.sandbox.system-container" ||
        klass=="com.apple.sandbox.application-group" ||
        klass=="com.apple.sandbox.container" ||
        klass=="com.apple.app-sandbox.read" ||
        klass=="com.apple.app-sandbox.read-write" ||
        isMachServiceClass(klass) ||
        isIokitClass(klass) ||
        isTccServiceClass(klass);
}
inline bool validFlags(uint64_t flags,bool targeted) {
 /* 0x10 = _SANDBOX_EXTENSION_NO_REPORT (libsystem_sandbox.dylib+0x416c).
  * 0x10000 = PID-only targeted (_sandbox_extension_issue_file_to_process_by_pid);
  * 0x30000 = audit-token targeted (PID + version). 0x20000 alone stays refused. */
 if(flags & ~0x30053ULL) return false;
 uint64_t tbits=flags & 0x30000ULL;
 if(tbits!=0 && tbits!=0x10000ULL && tbits!=0x30000ULL) return false;
 return targeted==(tbits!=0);
}
// What a consume or release touched, for diagnostics only; never the secret.
struct Seen {std::string klass,path; uint64_t handle=0; bool targeted=false;};
class Service {
 struct Record {std::string klass,path; Identity issuer,target; bool targeted; uint64_t flags,epoch,created,expires;};
 struct Reference {std::string token; Identity owner;};
 std::mutex mutex_; std::map<std::string,Record> records_; std::map<uint64_t,Reference> handles_;
 uint64_t epoch_=0,next_=1; size_t per_,total_;
 void reap(uint64_t now) {for(auto it=records_.begin();it!=records_.end();) {
  if(it->second.expires<=now) it=records_.erase(it);else ++it;
 }}
public:
 explicit Service(size_t per=2048,size_t total=32768):per_(per),total_(total) {
  if(getrandom(&epoch_,sizeof(epoch_),0)!=sizeof(epoch_)) epoch_=0;
 }
 static bool random(std::array<unsigned char,32>& out) {
  size_t at=0;while(at<out.size()) {auto n=getrandom(out.data()+at,out.size()-at,0);if(n<=0)return false;at+=n;}return true;
 }
 int issue(const Identity& issuer,const Identity& target,bool targeted,const std::string& klass,
           const std::string& path,uint64_t flags,uint64_t now,bool authority,
           const std::function<bool(const std::string&)>& copy) {
  std::lock_guard lock(mutex_);reap(now);
  if(!authority) return -13;
  bool machClass=isMachServiceClass(klass);
  bool iokitClass=isIokitClass(klass);
  bool nonPathClass=machClass || iokitClass;
  bool tccClass=isTccServiceClass(klass);
  if(!supportedClass(klass) || !validFlags(flags,targeted) ||
     (tccClass ? (!path.empty() && path[0]!='/')
               : (path.empty() || (nonPathClass ? (path.find('/')!=std::string::npos) : (path[0]!='/')))))
   return -13;
  size_t count=0;for(const auto& item:records_)if(item.second.issuer.birth==issuer.birth)++count;
  if(count>=per_ || records_.size()>=total_ || !epoch_)return -12;
  std::array<unsigned char,32> secret{};if(!random(secret))return -12;
  static const char hex[]="0123456789abcdef";
  std::string token="xsb1.";
  for(int i=15;i>=0;--i)token+=hex[(epoch_>>(i*4))&15];
  token+='.';
  for(auto c:secret){token+=hex[c>>4];token+=hex[c&15];}
  if(records_.count(token))return -12;
  records_.emplace(token,Record{klass,path,issuer,target,targeted,flags,epoch_,now,now+600000});
  if(!copy(token)){records_.erase(token);return -14;}return 0;
 }
 int consume(const Identity& owner,const std::string& token,uint64_t now,const std::function<bool(uint64_t)>& copy,Seen* seen=nullptr) {
  std::lock_guard lock(mutex_);reap(now);
  auto it=records_.find(token);if(it==records_.end() || it->second.epoch!=epoch_)return -22;
  auto& r=it->second;
  if(seen){seen->klass=r.klass;seen->path=r.path;seen->targeted=r.targeted;}
  if(r.targeted && !(r.target==owner))return -13;
  size_t count=0;for(const auto& item:handles_)if(item.second.owner==owner)++count;
  if(count>=per_ || handles_.size()>=total_ || next_>INT64_MAX)return -12;
  uint64_t handle=next_++; // burned even on failed copyout, never reused
  handles_.emplace(handle,Reference{token,owner});
  if(seen)seen->handle=handle;
  if(!copy(handle)){handles_.erase(handle);return -14;}
  // Untargeted tokens bind at first successful consume, preventing transfer
  // after exec or to another process. Repeated consumes are separate refs.
  if(!r.targeted){r.targeted=true;r.target=owner;}
  return 0;
 }
 int release(const Identity& owner,uint64_t handle,Seen* seen=nullptr) {
  std::lock_guard lock(mutex_);auto it=handles_.find(handle);
  if(seen)seen->handle=handle;
  if(it==handles_.end())return -22;
  if(seen){auto r=records_.find(it->second.token);if(r!=records_.end()){seen->klass=r->second.klass;seen->path=r->second.path;}}
  if(!(it->second.owner==owner))return -13;
  handles_.erase(it);return 0;
 }
 void retire(uint64_t birth) {
  std::lock_guard lock(mutex_);
  for(auto it=handles_.begin();it!=handles_.end();)if(it->second.owner.birth==birth)it=handles_.erase(it);else ++it;
  for(auto it=records_.begin();it!=records_.end();)if(it->second.targeted && it->second.target.birth==birth)it=records_.erase(it);else ++it;
 }
 static Service& get(){static Service service;return service;}
};
}
