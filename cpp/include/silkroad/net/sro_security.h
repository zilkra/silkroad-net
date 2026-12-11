#pragma once

#include "silkroad/net/blowfish.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

namespace silkroad {
namespace net {

struct ServerHandshakeState {
    uint8_t hs_key[8];
    uint32_t g;
    uint32_t p;
    uint32_t x;
    uint32_t A;
};

// Fills out[0..len) with random bytes. The handshake draws all of its secret values through one of
// these; the default is the OS CSPRNG, and tests pass a fixed byte stream to get a repeatable handshake.
// Draw order for GenerateServerHandshake: 4 bytes (little-endian) for each of the two primes, 4 bytes
// for the private exponent, then 8 bytes for the handshake key. A zero byte in the key and a zero
// exponent are redrawn, so a stream without zeros is consumed exactly: 20 bytes.
typedef std::function<void(uint8_t *out, size_t len)> RandomBytesFn;

class SroSecurity {
public:
    SroSecurity();

    void InitializeCount(uint32_t count_seed);
    uint8_t NextCountByte();

    void InitializeCrc(uint32_t crc_seed);
    // crc byte of data[0..len). No data (len 0, any pointer) gives 0.
    uint8_t ComputeCrcByte(const uint8_t *data, size_t len) const;

    static uint32_t ModPow(uint32_t base, uint32_t exp, uint32_t mod);
    static void KeyTransform(uint8_t key[8], uint32_t value, uint8_t key_byte);
    static ServerHandshakeState GenerateServerHandshake();
    static ServerHandshakeState GenerateServerHandshake(const RandomBytesFn &random_bytes);
    static std::vector<uint8_t> ServerMaterial20(const ServerHandshakeState &st);
    void BeginServerHandshake(const ServerHandshakeState &st);
    bool AcceptClientResponse(const uint8_t body12[12], uint8_t server_sig_out[8]);
    bool BeginClientHandshake(const uint8_t *server_hello_body, size_t len);
    bool BeginClientHandshakeForTest(const uint8_t *server_hello_body,
                                     size_t len,
                                     uint32_t forced_y);
    std::vector<uint8_t> BuildClientResponse();
    bool AcceptServerProof(const uint8_t *body, size_t len);
    static void ComputeClientSignature(uint32_t shared_secret,
                                       uint32_t server_public,
                                       uint32_t client_public,
                                       const uint8_t hs_key[8],
                                       uint8_t out[8]);
    static void ComputeServerSignature(uint32_t shared_secret,
                                       uint32_t server_public,
                                       uint32_t client_public,
                                       const uint8_t hs_key[8],
                                       uint8_t out[8]);
    static void DeriveSessionKey(uint32_t shared_secret,
                                 uint32_t server_public,
                                 uint32_t client_public,
                                 const uint8_t hs_key[8],
                                 uint8_t out[8]);
    static std::vector<uint8_t> BuildHandshakeSetup(uint8_t flags,
                                                    uint32_t count_seed,
                                                    uint32_t crc_seed,
                                                    const uint8_t key[8],
                                                    const uint8_t *server_material = nullptr,
                                                    size_t server_material_len = 0);

    bool HandleClientResponse(const uint8_t *body, size_t len);
    void SetSessionKey(const uint8_t key[8]);
    bool encryption_ready() const;
    const Blowfish &blowfish() const;

private:
    uint8_t count_current_;
    uint8_t count_a_;
    uint8_t count_b_;
    uint8_t crc_seed_;
    bool encryption_ready_;
    Blowfish blowfish_;
    ServerHandshakeState server_state_;
    uint32_t client_g_;
    uint32_t client_p_;
    uint32_t client_A_;
    uint32_t client_B_;
    uint32_t client_K_;
    uint8_t client_hs_key_[8];
};

} // namespace net
} // namespace silkroad
