// The logging hook: silent without a sink, formatted text and level with one.
#include "silkroad/net/net_log.h"

#include <cstdio>
#include <string>
#include <vector>

namespace {

std::vector<std::pair<int, std::string> > g_seen;

void Record(silkroad::net::NetLogLevel level, const char *message) {
    g_seen.push_back(std::make_pair(static_cast<int>(level), std::string(message)));
}

int g_failures = 0;

void Check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

} // namespace

int main() {
    using namespace silkroad::net;

    SetNetLogSink(nullptr);
    NetLog(NetLogLevel::Info, "nobody listens %d", 1);  // must not crash
    Check(GetNetLogSink() == nullptr, "no sink by default");

    SetNetLogSink(&Record);
    Check(GetNetLogSink() == &Record, "sink installed");
    NetLog(NetLogLevel::Info, "connector CLOSE sock=%llu by thread=%lu", 7ull, 9ul);
    NetLog(NetLogLevel::Error, "plain text");
    Check(g_seen.size() == 2, "two messages delivered");
    if (g_seen.size() == 2) {
        Check(g_seen[0].second == "connector CLOSE sock=7 by thread=9", "message is formatted");
        Check(g_seen[0].first == static_cast<int>(NetLogLevel::Info), "info level");
        Check(g_seen[1].first == static_cast<int>(NetLogLevel::Error), "error level");
    }

    const std::string longtext(2000, 'x');
    NetLog(NetLogLevel::Warn, "%s", longtext.c_str());
    Check(g_seen.size() == 3 && g_seen[2].second.size() == 511, "long message is cut to 511 characters");

    SetNetLogSink(nullptr);
    NetLog(NetLogLevel::Info, "dropped");
    Check(g_seen.size() == 3, "removing the sink stops delivery");

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("net_log: all checks passed\n");
    return 0;
}
