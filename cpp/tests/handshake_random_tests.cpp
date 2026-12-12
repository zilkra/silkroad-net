// The server handshake draws its random values through an injectable source.
#include "silkroad/net/sro_security.h"

#include <cstdio>
#include <cstring>

namespace {

int g_failures = 0;

void Check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

bool IsPrime(uint32_t v) {
    if (v < 2) return false;
    for (uint64_t d = 2; d * d <= v; ++d) {
        if (v % d == 0) return false;
    }
    return true;
}

struct Stream {
    const uint8_t *data;
    size_t size;
    size_t pos;
    void operator()(uint8_t *out, size_t len) {
        for (size_t i = 0; i < len; ++i) out[i] = (pos < size) ? data[pos++] : 0xee;
    }
};

} // namespace

int main() {
    using namespace silkroad::net;

    const uint8_t stream[20] = {0x39, 0x5a, 0x34, 0x12, 0x4f, 0x77, 0x21, 0x5e, 0x6b, 0x01,
                                0x00, 0x07, 0xa3, 0xb2, 0x3d, 0x0d, 0xf6, 0x9f, 0xc6, 0x1f};
    Stream a = {stream, sizeof(stream), 0};
    const ServerHandshakeState st = SroSecurity::GenerateServerHandshake([&a](uint8_t *o, size_t n) { a(o, n); });
    Stream b = {stream, sizeof(stream), 0};
    const ServerHandshakeState again = SroSecurity::GenerateServerHandshake([&b](uint8_t *o, size_t n) { b(o, n); });

    Check(a.pos == 20, "the stream is consumed exactly");
    Check(st.g == again.g && st.p == again.p && st.x == again.x && st.A == again.A, "same stream, same handshake");
    Check(st.g < st.p, "g is below p");
    Check(IsPrime(st.g) && IsPrime(st.p), "g and p are prime");
    Check(st.x == 0x0700016bu, "x comes from the stream");
    Check(std::memcmp(st.hs_key, stream + 12, 8) == 0, "the handshake key comes from the stream");
    Check(st.A == SroSecurity::ModPow(st.g, st.x, st.p), "A = g^x mod p");

    // a zero key byte is read again, so one more byte is used
    const uint8_t with_zero[21] = {0x39, 0x5a, 0x34, 0x12, 0x4f, 0x77, 0x21, 0x5e, 0x6b, 0x01, 0x00,
                                   0x07, 0xa3, 0x00, 0xb2, 0x3d, 0x0d, 0xf6, 0x9f, 0xc6, 0x1f};
    Stream c = {with_zero, sizeof(with_zero), 0};
    const ServerHandshakeState z = SroSecurity::GenerateServerHandshake([&c](uint8_t *o, size_t n) { c(o, n); });
    Check(c.pos == 21, "a zero key byte is drawn again");
    Check(z.hs_key[0] == 0xa3 && z.hs_key[1] == 0xb2, "the zero byte is skipped");

    // the default source still works and gives a different handshake each time
    const ServerHandshakeState r1 = SroSecurity::GenerateServerHandshake();
    const ServerHandshakeState r2 = SroSecurity::GenerateServerHandshake();
    Check(r1.g < r1.p && r2.g < r2.p, "default source: g below p");
    Check(IsPrime(r1.g) && IsPrime(r1.p), "default source: primes");
    Check(r1.x != 0 && r2.x != 0, "default source: x is not zero");
    Check(std::memcmp(r1.hs_key, r2.hs_key, 8) != 0, "default source differs between calls");

    // A proof without a handshake is refused, even one that is right for an all-zero state.
    {
        uint8_t body[12] = {};
        const uint8_t no_key[8] = {};
        SroSecurity::ComputeClientSignature(SroSecurity::ModPow(0, 0, 0), 0, 0, no_key, body + 4);
        uint8_t proof[8] = {};
        SroSecurity server;
        Check(!server.AcceptClientResponse(body, proof), "client response before BeginServerHandshake");

        SroSecurity::ComputeServerSignature(0, 0, 0, no_key, proof);
        SroSecurity client;
        Check(!client.AcceptServerProof(proof, sizeof(proof)), "server proof before BeginClientHandshake");
    }

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("handshake_random: all checks passed\n");
    return 0;
}
