#pragma once

// Logging hook for the network core. The packet, security and connector code never owns a logger:
// it reports through NetLog(), and the host program decides where the text goes.
//
// With no sink installed NetLog() does nothing. The sink is one plain function pointer, set once
// at start-up; installing it is not guarded against a concurrent NetLog() on another thread, so
// do it before the first connection is made. Header-only on purpose.

#include <atomic>
#include <cstdarg>
#include <cstdio>

namespace silkroad {
namespace net {

enum class NetLogLevel {
    Debug,
    Info,
    Warn,
    Error
};

// Receives one finished, NUL-terminated message (no newline, no timestamp).
typedef void (*NetLogSink)(NetLogLevel level, const char *message);

namespace detail {
inline std::atomic<NetLogSink> &SinkSlot() {
    static std::atomic<NetLogSink> slot(nullptr);
    return slot;
}
} // namespace detail

// Pass nullptr to remove the sink.
inline void SetNetLogSink(NetLogSink sink) {
    detail::SinkSlot().store(sink);
}

inline NetLogSink GetNetLogSink() {
    return detail::SinkSlot().load();
}

// printf-style. Messages longer than 511 characters are truncated.
inline void NetLog(NetLogLevel level, const char *format, ...) {
    const NetLogSink sink = detail::SinkSlot().load();
    if (sink == nullptr || format == nullptr) {
        return;
    }
    char buffer[512];
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(buffer, sizeof(buffer), format, arguments);
    va_end(arguments);
    buffer[sizeof(buffer) - 1] = '\0';
    sink(level, buffer);
}

} // namespace net
} // namespace silkroad
