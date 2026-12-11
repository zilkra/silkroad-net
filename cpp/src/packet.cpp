#include "silkroad/net/packet.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace silkroad {
namespace net {
namespace {

uint16_t ReadLe16(const std::vector<uint8_t> &bytes, size_t offset) {
    return static_cast<uint16_t>(bytes[offset] |
                                 (static_cast<uint16_t>(bytes[offset + 1]) << 8));
}

void WriteLe16(std::vector<uint8_t> &bytes, size_t offset, uint16_t value) {
    bytes[offset] = static_cast<uint8_t>(value);
    bytes[offset + 1] = static_cast<uint8_t>(value >> 8);
}

size_t RoundUp8(size_t value) {
    return (value + 7u) & ~static_cast<size_t>(7u);
}

} // namespace

Packet Packet::Parse(const std::vector<uint8_t> &frame) {
    Packet packet;
    if (frame.size() < 6) {
        return packet;
    }

    const uint16_t raw_size = ReadLe16(frame, 0);
    const size_t body_size = raw_size & 0x7fffu;
    packet.opcode = ReadLe16(frame, 2);

    packet.count = frame[4];  // transport count byte (preserved for relays)
    packet.crc = frame[5];    // transport crc byte
    const size_t available = frame.size() - 6;
    const size_t copy_size = std::min(body_size, available);
    packet.body.assign(frame.begin() + 6, frame.begin() + 6 + copy_size);
    return packet;
}

Packet Packet::ParseEncrypted(const std::vector<uint8_t> &frame,
                              const SroSecurity &security) {
    Packet packet;
    if (frame.size() < 2) {
        return packet;
    }

    const uint16_t size_field = ReadLe16(frame, 0);
    const size_t body_size = size_field & 0x7fffu;
    if ((size_field & 0x8000u) == 0) {
        return Parse(frame);
    }

    const size_t encrypted_size = RoundUp8(4 + body_size);
    if (frame.size() != 2 + encrypted_size) {
        return packet;
    }
    std::vector<uint8_t> region(frame.begin() + 2, frame.end());
    if (region.empty()) {
        return packet;
    }
    security.blowfish().Decode(region.data(), region.size());
    if (region.size() < 4 || body_size > region.size() - 4) {
        return Packet();
    }

    packet.opcode = ReadLe16(region, 0);
    packet.count = region[2];  // client's count byte (post-decrypt, preserved for relays)
    packet.crc = region[3];    // client's crc byte (0 on the count-only client cord)
    packet.body.assign(region.begin() + 4,
                       region.begin() + 4 + body_size);
    // The frame had the 0x8000 flag: record it so a relay can set the flag again.
    packet.encrypted = true;
    return packet;
}

// A relayed secure frame is [size|0x8000][opcode][count][crc][body][pad] with a PLAINTEXT
// body; running Blowfish over it would turn the opcode and body into garbage.
Packet Packet::ParseSecureRelay(const std::vector<uint8_t> &frame) {
    Packet packet;
    if (frame.size() < 6) return packet;
    const uint16_t size_field = ReadLe16(frame, 0);
    if ((size_field & 0x8000u) == 0) return Parse(frame);
    const size_t body_size = size_field & 0x7fffu;
    if (frame.size() != 2 + RoundUp8(4 + body_size)) return packet;
    packet.opcode = ReadLe16(frame, 2);
    packet.count = frame[4];
    packet.crc = frame[5];
    packet.body.assign(frame.begin() + 6, frame.begin() + 6 + body_size);
    packet.encrypted = true;
    return packet;
}

std::vector<uint8_t> Packet::Frame(SroSecurity *security, bool encrypted) const {
    if (body.size() > kMaxBodySize) {
        return std::vector<uint8_t>();
    }
    const uint16_t body_size = static_cast<uint16_t>(body.size());
    const uint16_t raw_size = static_cast<uint16_t>(body_size | (encrypted ? 0x8000u : 0u));

    std::vector<uint8_t> frame(6);
    WriteLe16(frame, 0, raw_size);
    WriteLe16(frame, 2, opcode);
    frame[4] = 0;
    frame[5] = 0;
    frame.insert(frame.end(), body.begin(), body.begin() + body_size);

    if (security != nullptr) {
        if (encrypted && body_size != 0) {
            security->blowfish().Encode(frame.data() + 6, body_size);
        }
        frame[4] = security->NextCountByte();
        frame[5] = 0;
        frame[5] = security->ComputeCrcByte(frame.data(), frame.size());
    }

    return frame;
}

std::vector<uint8_t> Packet::Frame(SroSecurity &security, bool encrypted) const {
    return Frame(&security, encrypted);
}

std::vector<uint8_t> Packet::FrameEncrypted(SroSecurity &security,
                                            uint8_t count,
                                            uint8_t crc) const {
    if (body.size() > kMaxBodySize) {
        return std::vector<uint8_t>();
    }
    const uint16_t body_size = static_cast<uint16_t>(body.size());

    std::vector<uint8_t> region;
    region.reserve(RoundUp8(4 + body_size));
    region.push_back(static_cast<uint8_t>(opcode));
    region.push_back(static_cast<uint8_t>(opcode >> 8));
    region.push_back(count);
    region.push_back(crc);
    region.insert(region.end(), body.begin(), body.begin() + body_size);
    region.resize(RoundUp8(region.size()), 0);
    security.blowfish().Encode(region.data(), region.size());

    std::vector<uint8_t> frame(2);
    WriteLe16(frame, 0, static_cast<uint16_t>(body_size | 0x8000u));
    frame.insert(frame.end(), region.begin(), region.end());
    return frame;
}

std::vector<uint8_t> Packet::FrameSecure(SroSecurity &security) const {
    if (body.size() > kMaxBodySize) {
        return std::vector<uint8_t>();
    }
    const uint16_t body_size = static_cast<uint16_t>(body.size());

    // The plaintext frame as the crc sees it: 0x8000 set, count in place, crc byte zero.
    std::vector<uint8_t> plain(6);
    WriteLe16(plain, 0, static_cast<uint16_t>(body_size | 0x8000u));
    WriteLe16(plain, 2, opcode);
    plain[4] = security.NextCountByte();
    plain[5] = 0;
    plain.insert(plain.end(), body.begin(), body.end());
    const uint8_t count = plain[4];
    const uint8_t crc = security.ComputeCrcByte(plain.data(), plain.size());
    return FrameEncrypted(security, count, crc);
}

} // namespace net
} // namespace silkroad
