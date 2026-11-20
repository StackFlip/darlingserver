#pragma once
#include "darlingserver/sandbox-call12.hpp"
#include <string>
#include <fstream>
#include <sstream>
#include <cerrno>
#include <sys/xattr.h>
namespace XsimTokens {
// Conservative read/traverse subset using the issuer's real filesystem IDs
// and groups, not the server's authority. ACLs and symlink paths refuse.
// Visible extended attributes on fd: 0 none, 1 some, -1 unanswerable.
// A size-only flistxattr(fd,NULL,0) is an upper bound, not the list: on
// overlayfs it counts the layer's private trusted.overlay.* names, which the
// buffered call filters out (measured 2026-11-20 on the container root: size
// 44, list empty). Only the buffered list says whether metadata exists that
// this walker does not model.
template<class List>
inline int visibleXattrs(int fd,List list) {
 std::string names(256,'\0');
 for(;;) {
  ssize_t n=list(fd,names.data(),names.size());
  if(n>=0)return n>0?1:0;
  if(errno!=ERANGE || names.size()>=65536)return -1;
  names.resize(names.size()*4);
 }
}
inline int visibleXattrs(int fd) {
 return visibleXattrs(fd,[](int f,char* b,size_t s){return flistxattr(f,b,s);});
}
inline int pathPermission(const XsimSandboxCall12::OperatingCredential& c,const struct stat& st,int needed) {
 if(c.uid[3]==0 && c.dacOverride)return 0;
 bool group=c.gid[3]==st.st_gid;
 for(unsigned i=0;i<c.groupCount;i++)group=group || c.groups[i]==st.st_gid;
 unsigned bits=(st.st_mode>>(c.uid[3]==st.st_uid?6:group?3:0))&7;
 return (bits&needed)==unsigned(needed)?0:-13;
}
inline bool completeGroups(long pid,long tid,const XsimSandboxCall12::OperatingCredential& c) {
 std::ifstream status("/proc/"+std::to_string(pid)+"/task/"+std::to_string(tid)+"/status");
 std::string line;
 while(std::getline(status,line))if(line.compare(0,7,"Groups:")==0) {
  std::istringstream values(line.substr(7));uint64_t group;unsigned count=0;
  while(values>>group) {
   if(count>=64 || group>UINT32_MAX || c.groups[count++]!=group)return false;
  }
  return values.eof() && count==c.groupCount;
 }
 return false;
}
inline int authorizePath(long pid,long tid,const std::string& vroot,const std::string& path,std::string& normalized) {
 using namespace XsimSandboxCall12;
 OperatingCredential before{},after{};
 if(captureOperating(pid,tid,before) || !completeGroups(pid,tid,before))return -45;
 std::string host;
 const std::string escape="/Volumes/SystemRoot/";
 if(path.compare(0,escape.size(),escape)==0)host=path.substr(escape.size()-1);
 else if(!path.empty() && path[0]=='/')host=vroot+path;
 else return -13;
 if(host.size()>4095)return -63;
 Descriptor root(open(("/proc/"+std::to_string(pid)+"/root").c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));
 if(root.get()<0)return error(errno);
 int fd=dup(root.get());if(fd<0)return error(errno);
 normalized.clear();size_t pos=1;int code=0;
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
  if(next<0){code=error(errno);break;}
  close(fd);fd=next;normalized+='/'+part;
 }
 struct stat st{};
 if(!code && fstat(fd,&st))code=error(errno);
 if(!code && !(S_ISREG(st.st_mode)||S_ISDIR(st.st_mode)))code=-45;
 if(!code && visibleXattrs(fd)!=0)code=-45;
 if(!code)code=pathPermission(before,st,S_ISDIR(st.st_mode)?5:4);
 close(fd);
 if(captureOperating(pid,tid,after)||!completeGroups(pid,tid,after)||!sameOperating(before,after))return -35;
 return code;
}
}
