// A signal reaches EVFILT_SIGNAL once: when the server sends it, or when its handler runs if somebody else sent it.
#include <process_signal.hpp>

#include <cstdio>
#include <cstdlib>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); exit(1); } } while (0)

int main() {
	const int server = 100, other = 200, outside = 0;
	Xsim::SentSignals sent;

	// sent by the server, seen from a namespace below it: already reported, once
	sent.add(31);
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_USER, 31, outside, server, sent));
	// the same signal from outside the container
	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, 31, outside, server, sent));

	// Linux merges two signals that are blocked: one handler run
	sent.add(30);
	sent.add(30);
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_USER, 30, outside, server, sent));
	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, 30, outside, server, sent));

	// other signals and other senders are not affected
	sent.add(15);
	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, 1, outside, server, sent));
	CHECK(Xsim::signalNeedsHandlerPublication(SI_USER, 15, other, server, sent));
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_USER, 15, outside, server, sent));

	// in the server's own namespace its number shows
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_USER, 15, server, server, sent));

	// signals to one thread are not reported, nor are faults
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_TKILL, 15, other, server, sent));
	CHECK(!Xsim::signalNeedsHandlerPublication(SI_KERNEL, 11, outside, server, sent));

	// numbers that do not exist
	sent.add(0);
	sent.add(32);
	sent.add(-1);
	CHECK(!sent.take(0) && !sent.take(32) && !sent.take(-1));
	puts("ok");
}
