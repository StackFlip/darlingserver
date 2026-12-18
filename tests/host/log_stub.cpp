// Stand-in for src/logging.cpp. Use the real inline stream operators.
#include <darlingserver/logging.hpp>
#include <cstdio>

const DarlingServer::Log::EndLog DarlingServer::Log::endLog{};
std::atomic<int> DarlingServer::Log::_cachedMinLevel{1};
DarlingServer::Log::Type DarlingServer::Log::_minLevel() { return Type::Debug; }
DarlingServer::Log::Log(std::string category): _category(category) {}
void DarlingServer::Log::Stream::_initEnabled() { _buffer = std::make_unique<std::ostringstream>(); }
void DarlingServer::Log::Stream::_flushEnabled() {
	if (!_buffer || _buffer->str().empty()) return;
	std::fprintf(stderr, "  log[%s]: %s\n", _log._category.c_str(), _buffer->str().c_str());
	_buffer->str("");
}
