// Fixed storage; caller serializes with Thread::_rwlock. Formatting is cold-path only.
#pragma once
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <iomanip>
#include <mutex>
namespace SavedReplyCapture {
struct Event {
 const char* kind="empty";
 uint64_t sequence=0, lifetime=0;
 int pid=0, darwinPid=0, tid=0, darwinTid=0;
 unsigned depth=0, pending=0;
 int active=-1, call=-1, interrupted=-1;
 uint32_t number=0; int32_t code=0;
 size_t length=0, descriptors=0, addressSize=0;
 bool header=false;
 std::array<unsigned char,110> address{};
};
inline std::atomic<uint64_t> sequence{0};
inline std::string format(const Event& e) {
 std::ostringstream s;
 s<<e.kind<<" seq="<<e.sequence<<" lifetime="<<e.lifetime
  <<" pid="<<e.pid<<" darwin_pid="<<e.darwinPid<<" tid="<<e.tid<<" darwin_tid="<<e.darwinTid
  <<" depth="<<e.depth<<" pending_interrupts="<<e.pending<<" active="<<e.active
  <<" pending_call="<<e.call<<" interrupted="<<e.interrupted<<" header="<<e.header
  <<" number="<<e.number<<" code="<<e.code<<" length="<<e.length<<" descriptors="<<e.descriptors
  <<" address_size="<<e.addressSize<<" address_hex=";
 for(size_t i=0;i<e.addressSize && i<e.address.size();++i)s<<std::hex<<std::setw(2)<<std::setfill('0')<<unsigned(e.address[i]);
 return s.str();
}
class Ring {
 std::array<Event,64> entries{};
 uint64_t count=0;
public:
 void record(Event e) {e.sequence=++sequence;entries[count++%entries.size()]=e;}
 template<class Emit> void dump(Emit emit) const {
  uint64_t start=count>entries.size()?count-entries.size():0;
  for(auto i=start;i<count;++i)emit(format(entries[i%entries.size()]));
 }
};

inline bool enabled() {
 static const bool on = []() {
  const char* v = std::getenv("XSIM_SAVED_REPLY_CAPTURE");
  return v && v[0] == '1' && v[1] == '\0';
 }();
 return on;
}

// Replies sent after their Thread disappears still need a producer record.
inline Ring unowned;
inline std::mutex unownedLock;
template<class Message> void recordUnowned(const Message& message) {
 if (!enabled()) return;
 Event e;e.kind="send-unowned";e.pid=e.darwinPid=e.tid=e.darwinTid=-1;
 e.length=message.data().size();e.descriptors=message.descriptorCount();
 if(e.length>=8){e.header=true;memcpy(&e.number,message.data().data(),4);memcpy(&e.code,message.data().data()+4,4);}
 auto a=message.address();e.addressSize=a.rawSize();
 memcpy(e.address.data(),&a.raw(),std::min(e.addressSize,e.address.size()));
 std::lock_guard<std::mutex> lock(unownedLock);unowned.record(e);
}
template<class Emit> void dumpUnowned(Emit emit) {
 std::lock_guard<std::mutex> lock(unownedLock);unowned.dump(emit);
}
template<class AddressT> void recordUnownedRaw(const AddressT& a, const void* data, size_t length) {
 if (!enabled()) return;
 Event e;e.kind="send-unowned";e.pid=e.darwinPid=e.tid=e.darwinTid=-1;
 e.length=length;e.descriptors=0;
 if(length>=8 && data){e.header=true;memcpy(&e.number,data,4);memcpy(&e.code,static_cast<const unsigned char*>(data)+4,4);}
 e.addressSize=a.rawSize();
 memcpy(e.address.data(),&a.raw(),std::min(e.addressSize,e.address.size()));
 std::lock_guard<std::mutex> lock(unownedLock);unowned.record(e);
}
}
