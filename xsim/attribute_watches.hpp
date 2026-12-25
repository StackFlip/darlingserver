#pragma once
// One inotify instance for the files whose attributes programs wait for.
//
// A user has few inotify instances (fs.inotify.max_user_instances, often 128), and libkqueue needs one for each
// kqueue that watches a file. Nearly every simulator program watches the file for simulated memory warnings, for
// its attributes only. For such a watch the program gets a descriptor to poll instead: an eventfd that all the
// watchers of the file share. Nobody reads it, so a raised one wakes them all. Each then compares the file with
// what it knew.
#include <cerrno>
#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

namespace Xsim {
class AttributeWatches {
 // The descriptor keeps the file, so that its numbers cannot be used for another one.
 struct Watch {dev_t device; ino_t inode; off_t size; int file,event,number;};
 static constexpr size_t limit_=64;
 std::mutex mutex_;
 std::list<Watch> watches_;
 int inotify_=-1;

 static void close(Watch& watch) {::close(watch.file);::close(watch.event);}
 static void raise(const Watch& watch) {
  uint64_t one=1;
  [[maybe_unused]] auto written=::write(watch.event,&one,sizeof(one));
 }
 static int duplicate(int fd) {
  int copy=fcntl(fd,F_DUPFD_CLOEXEC,0);
  return copy<0?-errno:copy;
 }
 void drop(std::list<Watch>::iterator watch) {close(*watch);watches_.erase(watch);}
 void handle(const inotify_event& event) {
  if(event.mask&IN_Q_OVERFLOW) {
   for(auto& watch: watches_)raise(watch);
   return;
  }
  for(auto watch=watches_.begin();watch!=watches_.end();++watch) {
   if(watch->number!=event.wd)continue;
   if(event.mask&IN_IGNORED) {raise(*watch);drop(watch);return;}
   struct stat now{};
   if(fstat(watch->file,&now))return;
   // macOS counts a truncation as a change of the attributes, but not a write.
   bool truncated=(event.mask&IN_MODIFY) && now.st_size<watch->size;
   watch->size=now.st_size;
   if(truncated || event.mask&(IN_ATTRIB|IN_UNMOUNT))raise(*watch);
   // The last name is gone. Nobody can start to watch it by name again.
   if(now.st_nlink==0)inotify_rm_watch(inotify_,watch->number);
   return;
  }
 }
 void collectLocked() {
  alignas(inotify_event) char buffer[4096];
  for(;;) {
   auto size=read(inotify_,buffer,sizeof(buffer));
   if(size<0 && errno==EINTR)continue;
   if(size<=0)return;
   for(ssize_t at=0;at<size;) {
    auto& event=*reinterpret_cast<const inotify_event*>(buffer+at);
    at+=sizeof(event)+event.len;
    handle(event);
   }
  }
 }
public:
 AttributeWatches()=default;
 AttributeWatches(const AttributeWatches&)=delete;
 AttributeWatches& operator=(const AttributeWatches&)=delete;
 ~AttributeWatches() {for(auto& watch: watches_)close(watch);if(inotify_>=0)::close(inotify_);}

 // The descriptor to poll before collect(), or a negative errno.
 int open() {
  std::lock_guard lock(mutex_);
  if(inotify_<0 && (inotify_=inotify_init1(IN_NONBLOCK|IN_CLOEXEC))<0)return -errno;
  return inotify_;
 }
 void collect() {std::lock_guard lock(mutex_);if(inotify_>=0)collectLocked();}
 // Watches a regular file. Gives a descriptor that belongs to the caller, or a negative errno. A caller without
 // one can still use an instance of its own.
 int watch(int fd) {
  std::lock_guard lock(mutex_);
  struct stat now{};
  if(inotify_<0)return -EINVAL;
  if(fstat(fd,&now))return -errno;
  if(!S_ISREG(now.st_mode) || now.st_nlink==0)return -EINVAL;
  // Changes until now belong to the earlier watchers.
  collectLocked();
  for(auto& watch: watches_)
   if(watch.device==now.st_dev && watch.inode==now.st_ino)return duplicate(watch.event);
  if(watches_.size()>=limit_)return -ENOSPC;
  Watch watch{now.st_dev,now.st_ino,now.st_size,duplicate(fd),-1,-1};
  if(watch.file<0)return watch.file;
  const auto path="/proc/self/fd/"+std::to_string(fd);
  watch.event=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
  if(watch.event>=0)watch.number=inotify_add_watch(inotify_,path.c_str(),IN_ATTRIB|IN_MODIFY);
  if(watch.number<0) {
   int error=errno;
   ::close(watch.file);if(watch.event>=0)::close(watch.event);
   return -error;
  }
  watches_.push_back(watch);
  return duplicate(watch.event);
 }
 size_t count() {std::lock_guard lock(mutex_);return watches_.size();}
};
}
