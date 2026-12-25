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
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <sys/random.h>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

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
// Classes for files of the issuer. The path check limits them to files that the
// issuer can use itself, so an app may issue them too, as on a Mac.
inline bool anyoneMayIssue(const std::string& klass) {
 return klass=="com.apple.app-sandbox.read" || klass=="com.apple.app-sandbox.read-write" ||
        klass=="com.apple.quicklook.readonly";
}
inline bool supportedClass(const std::string& klass) {
 return anyoneMayIssue(klass) ||
        klass=="com.apple.Pasteboard-readonly" ||
        klass=="com.apple.sandbox.system-group" ||
        klass=="com.apple.sandbox.system-container" ||
        klass=="com.apple.sandbox.application-group" ||
        klass=="com.apple.sandbox.container" ||
        isMachServiceClass(klass) ||
        isIokitClass(klass) ||
        isTccServiceClass(klass);
}
inline bool validFlags(uint64_t flags,bool targeted) {
 /* The values of the constants that libsystem_sandbox exports: 0x2 CANONICAL,
  * 0x10 NO_REPORT, 0x20 NOFOLLOW (the path walk never follows links) and
  * 0x40 NO_STORAGE_CLASS. 0x4 PREFIXMATCH stays refused.
  * 0x10000 = PID-only targeted (_sandbox_extension_issue_file_to_process_by_pid);
  * 0x30000 = audit-token targeted (PID + version). 0x20000 alone stays refused. */
 if(flags & ~0x30073ULL) return false;
 uint64_t tbits=flags & 0x30000ULL;
 if(tbits!=0 && tbits!=0x10000ULL && tbits!=0x30000ULL) return false;
 return targeted==(tbits!=0);
}
// What a consume or release touched, for diagnostics only; never the secret.
struct Seen {std::string klass,path; uint64_t handle=0; bool targeted=false;};
// Snapshot under the service lock. Counts refer to records per issuer on
// issue, and to live handles per owner on consume.
struct Refusal {
 const char* reason=nullptr;
 size_t count=0, total=0;
};
class Service {
 using ExpiryQueue=std::multimap<uint64_t,std::string>;
 struct Record {
  std::string klass,path;
  Identity issuer,target;
  bool targeted; // it ends with target
  bool exclusive; // issued to target, so nobody else may use it
  uint64_t flags,epoch,created;
  ExpiryQueue::iterator expiry;
 };
 struct Reference {std::string token; Identity owner;};
 using Records=std::unordered_map<std::string,Record>;
 using Handles=std::unordered_map<uint64_t,Reference>;
 std::mutex mutex_;
 Records records_;
 Handles handles_;
 std::unordered_map<uint64_t,size_t> issuerCounts_;
 std::map<Identity,size_t> ownerCounts_;
 ExpiryQueue expiryQueue_;
 // Retirement follows the target/owner lifetime, never the issuer lifetime.
 std::unordered_map<uint64_t,std::unordered_set<std::string>> targets_;
 std::unordered_map<uint64_t,std::unordered_set<uint64_t>> ownedHandles_;
 uint64_t epoch_=0,next_=1;
 size_t per_,total_;

 static int refuse(Refusal* out,const char* reason,size_t count,size_t total) {
  if(out)*out={reason,count,total};
  return -12;
 }
 // Keep publication under the lock. The callback may return false or
 // throw, and neither failure may leave a usable token or reference.
 template<class Copy,class Value,class Rollback>
 static int copyOut(const Copy& copy,const Value& value,Rollback rollback) {
  try {
   if(copy(value))return 0;
  } catch(...) {
   rollback();
   throw;
  }
  rollback();
  return -14;
 }
 template<class Counts,class Key>
 static size_t countFor(const Counts& counts,const Key& key) {
  auto it=counts.find(key);
  return it==counts.end()?0:it->second;
 }
 template<class Counts,class Key>
 static void decrement(Counts& counts,const Key& key) {
  auto it=counts.find(key);
  if(--it->second==0)counts.erase(it);
 }
 template<class Index,class Key>
 static void unlink(Index& index,uint64_t birth,const Key& key) {
  auto it=index.find(birth);
  it->second.erase(key);
  if(it->second.empty())index.erase(it);
 }
 void eraseRecord(Records::iterator it) {
  const auto& r=it->second;
  if(r.targeted)unlink(targets_,r.target.birth,it->first);
  decrement(issuerCounts_,r.issuer.birth);
  expiryQueue_.erase(r.expiry);
  records_.erase(it);
 }
 void eraseHandle(Handles::iterator it) {
  const auto& owner=it->second.owner;
  unlink(ownedHandles_,owner.birth,it->first);
  decrement(ownerCounts_,owner);
  handles_.erase(it);
 }
 void reap(uint64_t now) {
  // Expiration ends new consumes. Outstanding handles remain releasable.
  while(!expiryQueue_.empty() && expiryQueue_.begin()->first<=now)
   eraseRecord(records_.find(expiryQueue_.begin()->second));
 }
public:
 explicit Service(size_t per=2048,size_t total=32768):per_(per),total_(total) {
  if(getrandom(&epoch_,sizeof(epoch_),0)!=sizeof(epoch_)) epoch_=0;
 }
 static bool random(std::array<unsigned char,32>& out) {
  size_t at=0;while(at<out.size()) {auto n=getrandom(out.data()+at,out.size()-at,0);if(n<=0)return false;at+=n;}return true;
 }
 int issue(const Identity& issuer,const Identity& target,bool targeted,const std::string& klass,
           const std::string& path,uint64_t flags,uint64_t now,bool authority,
           const std::function<bool(const std::string&)>& copy,Refusal* refusal=nullptr) {
  std::lock_guard lock(mutex_);reap(now);
  if(refusal)*refusal={};
  if(!authority) return -13;
  bool machClass=isMachServiceClass(klass);
  bool iokitClass=isIokitClass(klass);
  bool nonPathClass=machClass || iokitClass;
  bool tccClass=isTccServiceClass(klass);
  if(!supportedClass(klass) || !validFlags(flags,targeted) ||
     (tccClass ? (!path.empty() && path[0]!='/')
               : (path.empty() || (nonPathClass ? (path.find('/')!=std::string::npos) : (path[0]!='/')))))
   return -13;
  const size_t count=countFor(issuerCounts_,issuer.birth);
  if(count>=per_)return refuse(refusal,"quota_issuer",count,records_.size());
  if(records_.size()>=total_)return refuse(refusal,"quota_total",count,records_.size());
  if(!epoch_)return refuse(refusal,"epoch",count,records_.size());
  std::array<unsigned char,32> secret{};
  if(!random(secret))return refuse(refusal,"random",count,records_.size());
  static const char hex[]="0123456789abcdef";
  std::string token="xsb1.";
  for(int i=15;i>=0;--i)token+=hex[(epoch_>>(i*4))&15];
  token+='.';
  for(auto c:secret){token+=hex[c>>4];token+=hex[c&15];}
  if(records_.count(token))return refuse(refusal,"collision",count,records_.size());
  auto expiry=expiryQueue_.emplace(now+600000,token);
  auto it=records_.emplace(token,Record{klass,path,issuer,target,targeted,targeted,flags,epoch_,now,expiry}).first;
  ++issuerCounts_[issuer.birth];
  if(targeted)targets_[target.birth].insert(token);
  return copyOut(copy,token,[&]{eraseRecord(it);});
 }
 int consume(const Identity& owner,const std::string& token,uint64_t now,const std::function<bool(uint64_t)>& copy,
             Seen* seen=nullptr,Refusal* refusal=nullptr) {
  std::lock_guard lock(mutex_);reap(now);
  if(refusal)*refusal={};
  auto it=records_.find(token);if(it==records_.end() || it->second.epoch!=epoch_)return -22;
  auto& r=it->second;
  if(seen){seen->klass=r.klass;seen->path=r.path;seen->targeted=r.targeted;}
  if(r.exclusive && !(r.target==owner))return -13;
  const size_t count=countFor(ownerCounts_,owner);
  if(count>=per_)return refuse(refusal,"quota_owner",count,handles_.size());
  if(handles_.size()>=total_)return refuse(refusal,"quota_total",count,handles_.size());
  if(next_>INT64_MAX)return refuse(refusal,"handle_limit",count,handles_.size());
  uint64_t handle=next_++; // burned even on failed copyout, never reused
  auto ref=handles_.emplace(handle,Reference{token,owner}).first;
  ++ownerCounts_[owner];
  ownedHandles_[owner.birth].insert(handle);
  if(seen)seen->handle=handle;
  // Stage the reverse index before publication. An untargeted token ends with
  // the first process that uses it, but others may use it until then: services
  // hand such tokens on to their extensions. Each use gets its own reference.
  if(!r.targeted)targets_[owner.birth].insert(token);
  int result=copyOut(copy,handle,[&] {
   if(!r.targeted)unlink(targets_,owner.birth,token);
   eraseHandle(ref);
  });
  if(!result && !r.targeted){r.targeted=true;r.target=owner;}
  return result;
 }
 int release(const Identity& owner,uint64_t handle,Seen* seen=nullptr) {
  std::lock_guard lock(mutex_);auto it=handles_.find(handle);
  if(seen)seen->handle=handle;
  if(it==handles_.end())return -22;
  if(seen){auto r=records_.find(it->second.token);if(r!=records_.end()){seen->klass=r->second.klass;seen->path=r->second.path;}}
  if(!(it->second.owner==owner))return -13;
  eraseHandle(it);return 0;
 }
 void retire(uint64_t birth) {
  std::lock_guard lock(mutex_);
  // Erasing the last member also removes its birth bucket.
  for(;;) {
   auto refs=ownedHandles_.find(birth);
   if(refs==ownedHandles_.end())break;
   eraseHandle(handles_.find(*refs->second.begin()));
  }
  for(;;) {
   auto tokens=targets_.find(birth);
   if(tokens==targets_.end())break;
   eraseRecord(records_.find(*tokens->second.begin()));
  }
 }
 static Service& get(){static Service service;return service;}
};
}
