// Real files, inotify, eventfd and epoll. See xsim/attribute_watches.hpp.
#include "attribute_watches.hpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <vector>
#include <sys/epoll.h>
#include <sys/time.h>

static std::string dir;
static std::string make(const std::string& name) {
 auto path=dir+"/"+name;
 int fd=open(path.c_str(),O_CREAT|O_RDWR|O_CLOEXEC,0600);
 assert(fd>=0 && write(fd,"text",4)==4);
 close(fd);
 return path;
}
// A program: it polls the descriptor on edges and never reads it.
struct Watcher {
 int event,poll;
 Watcher(Xsim::AttributeWatches& watches,const std::string& path) {
  int fd=open(path.c_str(),O_PATH|O_CLOEXEC); // As O_EVTONLY arrives.
  event=watches.watch(fd);
  close(fd);
  assert(event>=0);
  poll=epoll_create1(EPOLL_CLOEXEC);
  epoll_event wanted{};wanted.events=EPOLLIN|EPOLLET;
  assert(!epoll_ctl(poll,EPOLL_CTL_ADD,event,&wanted));
  woken(); // An earlier event of another watcher shows once.
 }
 ~Watcher() {close(event);close(poll);}
 bool woken() {epoll_event got{};return epoll_wait(poll,&got,1,0)==1;}
};
int main() {
 char name[]="/tmp/attribute-watches.XXXXXX";
 assert(mkdtemp(name));dir=name;
 Xsim::AttributeWatches watches;
 auto warning=make("warning"),other=make("other");
 int plain=open(warning.c_str(),O_RDONLY|O_CLOEXEC);
 assert(watches.watch(plain)==-EINVAL); // open() comes first.
 assert(watches.open()>=0 && watches.open()==watches.open());
 {
  Watcher first(watches,warning),second(watches,warning),unrelated(watches,other);
  assert(watches.count()==2);
  // Every watcher wakes for each change, and nobody wakes for another file.
  for(int round=0;round<3;++round) {
   assert(!chmod(warning.c_str(),round%2?0600:0644));
   watches.collect();
   assert(first.woken() && second.woken() && !unrelated.woken());
   assert(!first.woken() && !second.woken());
  }
  assert(!utimes(warning.c_str(),nullptr));
  watches.collect();
  assert(first.woken() && second.woken());
  // A write is not a change of the attributes, but a truncation is.
  int fd=open(warning.c_str(),O_WRONLY|O_APPEND|O_CLOEXEC);
  assert(write(fd,"more",4)==4);
  watches.collect();
  assert(!first.woken());
  assert(!ftruncate(fd,1));
  watches.collect();
  assert(first.woken() && second.woken());
  close(fd);
  // A late watcher does not take the change that is still in the queue from the others.
  assert(!chmod(warning.c_str(),0640));
  Watcher late(watches,warning);
  assert(first.woken() && second.woken() && !late.woken());
  // One that ends leaves the others alone.
  {Watcher brief(watches,warning);}
  assert(!chmod(warning.c_str(),0600));
  watches.collect();
  assert(first.woken() && late.woken());
  // Removing the file tells the watchers and ends the watch.
  assert(!unlink(warning.c_str()));
  watches.collect();
  assert(first.woken());
  watches.collect();
  assert(watches.count()==1);
  assert(watches.watch(plain)==-EINVAL);
 }
 // The file does not stay watched under its old numbers.
 warning=make("warning");
 {
  Watcher again(watches,warning);
  assert(!chmod(warning.c_str(),0644));
  watches.collect();
  assert(again.woken());
 }
 int folder=open(dir.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 assert(watches.watch(folder)==-EINVAL);
 close(folder);
 // The number of files has a limit, and those that are watched stay available.
 std::vector<std::string> files;std::vector<int> events;
 for(int i=0;;++i) {
  files.push_back(make("many"+std::to_string(i)));
  int fd=open(files.back().c_str(),O_RDONLY|O_CLOEXEC),event=watches.watch(fd);
  close(fd);
  if(event==-ENOSPC)break;
  assert(event>=0 && i<64);
  events.push_back(event);
 }
 assert(watches.count()==64);
 {Watcher still(watches,warning);}
 for(auto event: events)close(event);
 for(auto& file: files)unlink(file.c_str());
 unlink(warning.c_str());unlink(other.c_str());close(plain);
 assert(!rmdir(dir.c_str()));
 puts("PASS: one inotify instance wakes every watcher of a file's attributes");
}
