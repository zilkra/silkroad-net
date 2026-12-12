// Connector over a loopback socket: connect, send, receive, readability wait, close, failure.
#include "silkroad/net/connector.h"
#include "silkroad/net/net_log.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <ws2tcpip.h>
typedef SOCKET RawSocket;
static void CloseRaw(RawSocket s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int RawSocket;
static void CloseRaw(RawSocket s) { ::close(s); }
#endif

namespace {

int g_failures = 0;

void Check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

std::vector<std::string> g_log;

void Sink(silkroad::net::NetLogLevel, const char *message) {
    g_log.push_back(message);
}

// Listening socket on 127.0.0.1 with a free port; returns false if the host cannot do it.
bool Listen(RawSocket &listener, uint16_t &port) {
    listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listener, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) return false;
    if (::listen(listener, 1) != 0) return false;
    socklen_t len = sizeof(addr);
    if (::getsockname(listener, reinterpret_cast<sockaddr *>(&addr), &len) != 0) return false;
    port = ntohs(addr.sin_port);
    return true;
}

} // namespace

int main() {
    using silkroad::net::Connector;
    using silkroad::net::SetNetLogSink;

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    RawSocket listener;
    uint16_t port = 0;
    if (!Listen(listener, port)) {
        std::fprintf(stderr, "cannot listen on loopback\n");
        return 1;
    }

    // Server thread: read 5 bytes, answer with 3 bytes, then close.
    std::thread server([listener]() {
        RawSocket peer = ::accept(listener, nullptr, nullptr);
        char in[5] = {};
        int got = 0;
        while (got < 5) {
            const int n = ::recv(peer, in + got, 5 - got, 0);
            if (n <= 0) break;
            got += n;
        }
        if (got == 5 && std::memcmp(in, "hello", 5) == 0) {
            ::send(peer, "abc", 3, 0);
        }
        CloseRaw(peer);
    });

    SetNetLogSink(&Sink);
    {
        Connector c;
        Check(c.Connect("127.0.0.1", port), "connect to the loopback listener");
        const uint8_t hello[5] = {'h', 'e', 'l', 'l', 'o'};
        Check(c.SendAll(hello, 5), "send 5 bytes");
        Check(c.WaitReadable(5000), "reply becomes readable");
        uint8_t reply[3] = {};
        Check(c.RecvAll(reply, 3), "receive 3 bytes");
        Check(std::memcmp(reply, "abc", 3) == 0, "reply bytes");
        Check(c.last_recv_result() == 1 && c.last_recv_got() == 3, "success is recorded");

        // The server closes after its reply: the next read reports an orderly shutdown.
        uint8_t more[1] = {};
        Check(!c.RecvAll(more, 1), "read after the peer closed fails");
        Check(c.last_recv_result() == 0, "failure reason: orderly shutdown");
        Check(c.last_recv_got() == 0, "failure reason: no bytes received");
        Check(c.WaitReadable(1000), "a closed pipe reports readable so the read fails promptly");

        c.Close();
        Check(g_log.size() == 1 && g_log[0].find("connector CLOSE") == 0, "Close() logs one line through the hook");
        c.Close();
        Check(g_log.size() == 1, "closing twice logs once");
        Check(c.WaitReadable(0), "a closed connector reports readable");
    }
    SetNetLogSink(nullptr);
    server.join();

    // A second Connect closes the first connection instead of leaking it.
    {
        Connector c;
        Check(c.Connect("127.0.0.1", port), "first connect");
        RawSocket first = ::accept(listener, nullptr, nullptr);
        Check(c.Connect("127.0.0.1", port), "second connect");
        RawSocket second = ::accept(listener, nullptr, nullptr);
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(first, &readable);
        timeval tv = {5, 0};
        const bool ended = ::select(static_cast<int>(first) + 1, &readable, nullptr, nullptr, &tv) == 1;
        char byte = 0;
        Check(ended && ::recv(first, &byte, 1, 0) == 0, "the first connection was closed");
        CloseRaw(first);

        // Close() from another thread ends a read that is waiting.
        std::atomic<bool> returned(false);
        std::thread reader([&c, &returned]() {
            uint8_t b = 0;
            c.RecvAll(&b, 1);
            returned = true;
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        c.Close();
        for (int i = 0; i < 100 && !returned; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        Check(returned, "Close() wakes a waiting read");
        CloseRaw(second);   // also ends the read when the check above failed
        reader.join();
    }

    // Nothing listens on this port any more.
    CloseRaw(listener);
    {
        Connector c;
        Check(!c.Connect("127.0.0.1", port), "connect to a closed port fails");
    }

#ifdef _WIN32
    WSACleanup();
#endif
    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("connector: all checks passed\n");
    return 0;
}
