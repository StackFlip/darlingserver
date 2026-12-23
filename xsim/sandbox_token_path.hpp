#pragma once
#include "darlingserver/sandbox-call12.hpp"
#include <string>
#include <cerrno>
#include <sys/xattr.h>
namespace XsimTokens {
// Conservative read/traverse subset using the issuer's real filesystem IDs
// and groups, not the server's authority. ACLs and symlink paths refuse.
// Non-user extended attributes on fd: 0 none (or only user.*), 1 some non-user.*, -1 unanswerable.
template<class List>
inline int visibleXattrs(int fd,List list) {
 return XsimSandboxCall12::visibleNonUserXattrs(fd,list);
}
inline int visibleXattrs(int fd) {
 return XsimSandboxCall12::visibleNonUserXattrs(fd);
}
inline int pathPermission(const XsimSandboxCall12::OperatingCredential& c,const struct stat& st,int needed) {
 if(c.uid[3]==0 && c.dacOverride)return 0;
 bool group=c.gid[3]==st.st_gid;
 for(unsigned i=0;i<c.groupCount;i++)group=group || c.groups[i]==st.st_gid;
 unsigned bits=(st.st_mode>>(c.uid[3]==st.st_uid?6:group?3:0))&7;
 return (bits&needed)==unsigned(needed)?0:-13;
}
inline int authorizePath(long pid,long tid,const std::string& vroot,const std::string& given,std::string& normalized,bool needWrite=false) {
 using namespace XsimSandboxCall12;
 // "/.nofollow/<path>" is <path> without following links, as this walk does.
 const std::string prefix="/.nofollow/";
 const std::string path=given.compare(0,prefix.size(),prefix)==0?given.substr(prefix.size()-1):given;
 OperatingCredential before{},after{};
 if(captureOperating(pid,tid,before))return -45;
 std::string host;
 const std::string escape="/Volumes/SystemRoot/";
 if(path.compare(0,escape.size(),escape)==0)host=path.substr(escape.size()-1);
 else if(!path.empty() && path[0]=='/')host=vroot+path;
 else return -13;
 if(host.size()>4095)return -63;
 Descriptor root(open(("/proc/"+std::to_string(pid)+"/root").c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));
 if(root.get()<0)return error(errno);
 int fd=dup(root.get());if(fd<0)return error(errno);
 normalized.clear();size_t pos=1;int code=0;bool missingLeaf=false;
 while(pos<=host.size()) {
  auto end=host.find('/',pos);if(end==std::string::npos)end=host.size();
  auto part=host.substr(pos,end-pos);pos=end+1;
  if(part.empty() || part==".")continue;
  if(part==".."){code=-13;break;}
  struct stat st{};
  if(fstat(fd,&st)){code=error(errno);break;}
  if(visibleXattrs(fd)!=0){code=-45;break;}
  if((code=pathPermission(before,st,1)))break;
  int next=openat(fd,part.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if(next<0){
   int err=errno;
   if(err==ENOENT && needWrite && S_ISDIR(st.st_mode)) {
    if((code=pathPermission(before,st,7)))break;
    normalized+='/'+part;
    while(pos<=host.size()) {
     auto remEnd=host.find('/',pos);if(remEnd==std::string::npos)remEnd=host.size();
     auto rem=host.substr(pos,remEnd-pos);pos=remEnd+1;
     if(rem.empty() || rem==".")continue;
     if(rem==".."){code=-13;break;}
     normalized+='/'+rem;
    }
    if(!code)missingLeaf=true;
    break;
   }
   code=error(err);
   break;
  }
  close(fd);fd=next;normalized+='/'+part;
 }
 struct stat st{};
 if(!code && !missingLeaf) {
  if(fstat(fd,&st))code=error(errno);
  if(!code && !(S_ISREG(st.st_mode)||S_ISDIR(st.st_mode)))code=-45;
  if(!code && visibleXattrs(fd)!=0)code=-45;
  if(!code)code=pathPermission(before,st,S_ISDIR(st.st_mode)?(needWrite?7:5):(needWrite?6:4));
 }
 close(fd);
 if(captureOperating(pid,tid,after)||!sameOperating(before,after))return -35;
 return code;
}
// The SANDBOX_CHECK_POSIX_READABLE and _WRITEABLE questions: may this process
// use the file by its permission bits? 0 yes, 1 no, negative without an answer.
inline int checkPathPermission(long pid,long tid,const std::string& vroot,const std::string& path,bool needWrite) {
 std::string normalized;
 int code=authorizePath(pid,tid,vroot,path,normalized,needWrite);
 return code==-EACCES || code==-ENOENT || code==-ENOTDIR ? 1 : code;
}
}
