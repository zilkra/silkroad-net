#pragma once

#include "silkroad/net/sro_security.h"

#include <cstdint>
#include <vector>

namespace silkroad {
namespace net {

struct Packet {
    uint16_t opcode = 0;
    std::vector<uint8_t> body;
    // The frame's transport security bytes as received (header [count][crc]).
    // Filled in by Parse and ParseEncrypted; 0 for packets built locally.
    uint8_t count = 0;
    uint8_t crc = 0;
    // true when the size field carried the 0x8000 flag (a "secure" frame). ParseEncrypted
    // decrypts the body, so a relay that forwards the frame sets the flag again by itself.
    bool encrypted = false;

    static Packet Parse(const std::vector<uint8_t> &frame);
    static Packet ParseEncrypted(const std::vector<uint8_t> &frame,
                                 const SroSecurity &security);
    // Parses a frame with the 0x8000 flag whose body is NOT encrypted. Layout:
    // [size u16 | 0x8000][opcode u16][count u8][crc u8][body: size & 0x7fff][zero pad to 8].
    // Returns an empty Packet on a short or inconsistent frame.
    static Packet ParseSecureRelay(const std::vector<uint8_t> &frame);
    std::vector<uint8_t> Frame(SroSecurity *security = nullptr, bool encrypted = false) const;
    std::vector<uint8_t> Frame(SroSecurity &security, bool encrypted) const;
    std::vector<uint8_t> FrameEncrypted(SroSecurity &security,
                                        uint8_t count,
                                        uint8_t crc) const;
};

} // namespace net
} // namespace silkroad
