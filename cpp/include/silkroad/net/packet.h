#pragma once

#include "silkroad/net/sro_security.h"

#include <cstddef>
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

    // The largest body a frame can carry: the size field has 15 bits (bit 15 is the secure flag).
    static constexpr size_t kMaxBodySize = 0x7fff;

    static Packet Parse(const std::vector<uint8_t> &frame);
    static Packet ParseEncrypted(const std::vector<uint8_t> &frame,
                                 const SroSecurity &security);
    // Parses a frame with the 0x8000 flag whose body is NOT encrypted. Layout:
    // [size u16 | 0x8000][opcode u16][count u8][crc u8][body: size & 0x7fff][zero pad to 8].
    // Returns an empty Packet on a short or inconsistent frame.
    static Packet ParseSecureRelay(const std::vector<uint8_t> &frame);

    // The Frame* builders refuse a body longer than kMaxBodySize: they return an empty vector (a
    // built frame is never empty) and leave the count generator untouched.

    // Plain frame: [size u16][opcode u16][count u8][crc u8][body]. With a security object the count
    // byte comes from its generator and the crc byte is computed over the frame with the crc byte 0.
    // encrypted = true sets the 0x8000 flag and, when security is given, enciphers ONLY the body
    // (no padding, opcode/count/crc stay in the clear). No parser here reads that layout back; it
    // exists for diagnostic tools. For a real secure frame use FrameSecure or FrameEncrypted.
    std::vector<uint8_t> Frame(SroSecurity *security = nullptr, bool encrypted = false) const;
    std::vector<uint8_t> Frame(SroSecurity &security, bool encrypted) const;
    // Secure frame with caller-supplied count and crc bytes: [size | 0x8000 u16] then the Blowfish
    // encrypted region [opcode u16][count u8][crc u8][body][zero pad to a multiple of 8].
    // ParseEncrypted reads it back.
    std::vector<uint8_t> FrameEncrypted(SroSecurity &security,
                                        uint8_t count,
                                        uint8_t crc) const;
    // Stamped secure frame: the same layout as FrameEncrypted, with the count byte taken from the
    // security object's count generator and the crc byte computed by it. The crc covers the
    // plaintext frame [size | 0x8000][opcode][count][crc = 0][body], the way the plain path does.
    // A client uses it for requests the server only accepts in secure form.
    std::vector<uint8_t> FrameSecure(SroSecurity &security) const;
};

} // namespace net
} // namespace silkroad
