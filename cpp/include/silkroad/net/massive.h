#pragma once

// Writer for the "massive" message: the way a Silkroad module sends something bigger than one
// frame. Multipart (multipart.h) is the matching reader.
//
//   announce  opcode 0x600D, body [01][chunk_count u16][inner opcode u16]
//   data      opcode 0x600D, body [00][chunk bytes]   (chunk_count of them, in order)
//
// The inner body is cut into chunks of at most max_chunk bytes. An empty inner body is sent as
// one data frame holding only the 00 byte.

#include "silkroad/net/multipart.h"
#include "silkroad/net/packet.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace silkroad {
namespace net {

// Returns the announce frame followed by the data frames (as Packets, ready to Frame()).
// Returns an empty vector when the message would exceed Multipart::kMaxChunks or kMaxBytes.
inline std::vector<Packet> BuildMassive(uint16_t inner_opcode,
                                        const std::vector<uint8_t> &inner_body,
                                        size_t max_chunk = 4096) {
    std::vector<Packet> out;
    max_chunk = std::max<size_t>(1, std::min<size_t>(max_chunk, 0x7ffe));
    const size_t chunks = inner_body.empty() ? 1 : (inner_body.size() + max_chunk - 1) / max_chunk;
    if (chunks > Multipart::kMaxChunks || inner_body.size() > Multipart::kMaxBytes) {
        return out;
    }

    Packet announce;
    announce.opcode = Multipart::kOpcode;
    announce.body = {0x01,
                     static_cast<uint8_t>(chunks),
                     static_cast<uint8_t>(chunks >> 8),
                     static_cast<uint8_t>(inner_opcode),
                     static_cast<uint8_t>(inner_opcode >> 8)};
    out.push_back(announce);

    for (size_t i = 0; i < chunks; ++i) {
        const size_t begin = i * max_chunk;
        const size_t end = std::min(inner_body.size(), begin + max_chunk);
        Packet data;
        data.opcode = Multipart::kOpcode;
        data.body.push_back(0x00);
        data.body.insert(data.body.end(), inner_body.begin() + begin, inner_body.begin() + end);
        out.push_back(data);
    }
    return out;
}

} // namespace net
} // namespace silkroad
