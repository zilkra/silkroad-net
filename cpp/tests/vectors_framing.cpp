// Runs vectors/framing.txt.
#include "silkroad/net/massive.h"
#include "silkroad/net/multipart.h"
#include "silkroad/net/packet.h"
#include "silkroad/net/sro_security.h"
#include "vectors.h"

#include <string>

using silkroad::net::Multipart;
using silkroad::net::Packet;
using silkroad::net::SroSecurity;
typedef std::vector<uint8_t> Bytes;

namespace {

std::string Key(const char *prefix, size_t n, const char *suffix) {
    return std::string(prefix) + std::to_string(n) + suffix;
}

void CountSequence(const vec::Case &c) {
    SroSecurity s;
    s.InitializeCount(c.num("count_seed_u32"));
    Bytes counts;
    for (int i = 0; i < 8; ++i) counts.push_back(s.NextCountByte());
    vec::Bytes(c, "counts", counts, c.bytes("counts"));
}

void Crc(const vec::Case &c) {
    SroSecurity s;
    s.InitializeCrc(c.num("crc_seed_u32"));
    const Bytes data = c.bytes("data");
    // A non-null pointer even for empty data: the result must not depend on a null pointer.
    const uint8_t dummy = 0;
    vec::Num(c, "crc", s.ComputeCrcByte(data.empty() ? &dummy : data.data(), data.size()), c.num("crc_u8"));
    if (data.empty()) vec::Num(c, "crc with a null pointer", s.ComputeCrcByte(nullptr, 0), c.num("crc_u8"));
}

void Plain(const vec::Case &c) {
    Packet p;
    p.opcode = uint16_t(c.num("opcode_u16"));
    p.body = c.bytes("body");
    const Bytes frame = p.Frame(nullptr, false);
    vec::Bytes(c, "frame", frame, c.bytes("frame"));
    const Packet q = Packet::Parse(c.bytes("frame"));
    vec::Num(c, "parsed opcode", q.opcode, p.opcode);
    vec::Bytes(c, "parsed body", q.body, p.body);
    vec::Num(c, "parsed count", q.count, 0);
    vec::Num(c, "parsed crc", q.crc, 0);
    vec::True(c, "not marked secure", !q.encrypted);
}

void Stamped(const vec::Case &c) {
    SroSecurity s;
    s.InitializeCount(c.num("count_seed_u32"));
    s.InitializeCrc(c.num("crc_seed_u32"));
    for (size_t i = 0; c.has(Key("p", i, "_opcode_u16")); ++i) {
        Packet p;
        p.opcode = uint16_t(c.num(Key("p", i, "_opcode_u16")));
        p.body = c.bytes(Key("p", i, "_body"));
        const Bytes frame = p.Frame(s, false);
        vec::Bytes(c, Key("p", i, " frame").c_str(), frame, c.bytes(Key("p", i, "_frame")));
        const Packet q = Packet::Parse(c.bytes(Key("p", i, "_frame")));
        vec::Num(c, Key("p", i, " parsed count").c_str(), q.count, c.num(Key("p", i, "_count_u8")));
        vec::Num(c, Key("p", i, " parsed crc").c_str(), q.crc, c.num(Key("p", i, "_crc_u8")));
        vec::Bytes(c, Key("p", i, " parsed body").c_str(), q.body, p.body);
    }
}

void Encrypted(const vec::Case &c) {
    SroSecurity s;
    s.SetSessionKey(c.bytes("key").data());
    Packet p;
    p.opcode = uint16_t(c.num("opcode_u16"));
    p.body = c.bytes("body");
    vec::Bytes(c, "frame", p.FrameEncrypted(s, uint8_t(c.num("count_u8")), uint8_t(c.num("crc_u8"))), c.bytes("frame"));
    const Packet q = Packet::ParseEncrypted(c.bytes("frame"), s);
    vec::Num(c, "parsed opcode", q.opcode, p.opcode);
    vec::Num(c, "parsed count", q.count, c.num("count_u8"));
    vec::Num(c, "parsed crc", q.crc, c.num("crc_u8"));
    vec::Bytes(c, "parsed body", q.body, p.body);
    vec::True(c, "marked secure", q.encrypted);
}

void Secure(const vec::Case &c) {
    SroSecurity s;
    s.SetSessionKey(c.bytes("key").data());
    s.InitializeCount(c.num("count_seed_u32"));
    s.InitializeCrc(c.num("crc_seed_u32"));
    for (size_t i = 0; c.has(Key("p", i, "_opcode_u16")); ++i) {
        Packet p;
        p.opcode = uint16_t(c.num(Key("p", i, "_opcode_u16")));
        p.body = c.bytes(Key("p", i, "_body"));
        vec::Bytes(c, Key("p", i, " frame").c_str(), p.FrameSecure(s), c.bytes(Key("p", i, "_frame")));
        const Packet q = Packet::ParseEncrypted(c.bytes(Key("p", i, "_frame")), s);
        vec::Num(c, Key("p", i, " parsed opcode").c_str(), q.opcode, p.opcode);
        vec::Num(c, Key("p", i, " parsed count").c_str(), q.count, c.num(Key("p", i, "_count_u8")));
        vec::Num(c, Key("p", i, " parsed crc").c_str(), q.crc, c.num(Key("p", i, "_crc_u8")));
        vec::Bytes(c, Key("p", i, " parsed body").c_str(), q.body, p.body);
        vec::True(c, Key("p", i, " marked secure").c_str(), q.encrypted);
    }
}

void Flagged(const vec::Case &c) {
    SroSecurity s;
    s.SetSessionKey(c.bytes("key").data());
    s.InitializeCount(c.num("count_seed_u32"));
    s.InitializeCrc(c.num("crc_seed_u32"));
    Packet p;
    p.opcode = uint16_t(c.num("opcode_u16"));
    p.body = c.bytes("body");
    const std::string mode = c.text("mode");
    if (mode == "flag_only") vec::Bytes(c, "frame", p.Frame(nullptr, true), c.bytes("frame"));
    else if (mode == "body_enciphered") vec::Bytes(c, "frame", p.Frame(s, true), c.bytes("frame"));
    else vec::Fail(c.name, "unknown mode", mode, "flag_only or body_enciphered");
}

void FrameSize(const vec::Case &c) {
    SroSecurity s;
    s.SetSessionKey(c.bytes("key").data());
    s.InitializeCount(c.num("count_seed_u32"));
    s.InitializeCrc(c.num("crc_seed_u32"));
    Packet p;
    p.opcode = 0x7777;
    const uint32_t len = c.num("body_len_u16");
    for (uint32_t i = 0; i < len; ++i) p.body.push_back(uint8_t(i * 31 + 7));
    const std::string mode = c.text("mode");
    Bytes frame;
    if (mode == "plain") frame = p.Frame(nullptr, false);
    else if (mode == "flagged") frame = p.Frame(s, true);
    else if (mode == "stamped") frame = p.Frame(s, false);
    else if (mode == "encrypted") frame = p.FrameEncrypted(s, uint8_t(c.num("count_u8")), uint8_t(c.num("crc_u8")));
    else if (mode == "secure") frame = p.FrameSecure(s);
    else vec::Fail(c.name, "unknown mode", mode, "plain, flagged, stamped, encrypted or secure");
    const bool ok = c.text("result") == "ok";
    vec::True(c, ok ? "a frame is built" : "the frame is refused (empty)", frame.empty() == !ok);
    vec::Num(c, "next count byte", s.NextCountByte(), c.num("next_count_u8"));
    if (!ok) return;
    vec::Num(c, "frame length", uint32_t(frame.size()), c.num("frame_len_u32"));
    if (frame.size() >= 16) {
        vec::Bytes(c, "frame head", Bytes(frame.begin(), frame.begin() + 16), c.bytes("frame_head"));
        vec::Bytes(c, "frame tail", Bytes(frame.end() - 16, frame.end()), c.bytes("frame_tail"));
    }
}

void Relay(const vec::Case &c) {
    const Packet q = Packet::ParseSecureRelay(c.bytes("frame"));
    vec::Num(c, "opcode", q.opcode, c.num("opcode_u16"));
    vec::Num(c, "count", q.count, c.num("count_u8"));
    vec::Num(c, "crc", q.crc, c.num("crc_u8"));
    vec::Bytes(c, "body", q.body, c.bytes("body"));
    vec::True(c, "marked secure", q.encrypted);
}

void Parse(const vec::Case &c) {
    const std::string mode = c.text("mode");
    const Bytes frame = c.bytes("frame");
    SroSecurity s;
    const Bytes key = c.bytes("key");
    if (!key.empty()) s.SetSessionKey(key.data());
    Packet q;
    if (mode == "plain") q = Packet::Parse(frame);
    else if (mode == "encrypted") q = Packet::ParseEncrypted(frame, s);
    else if (mode == "relay") q = Packet::ParseSecureRelay(frame);
    else vec::Fail(c.name, "unknown mode", mode, "plain, encrypted or relay");

    if (c.text("result") == "empty") {
        vec::Num(c, "opcode of an empty result", q.opcode, 0);
        vec::True(c, "body of an empty result is empty", q.body.empty());
        return;
    }
    vec::Num(c, "opcode", q.opcode, c.num("opcode_u16"));
    vec::Num(c, "count", q.count, c.num("count_u8"));
    vec::Num(c, "crc", q.crc, c.num("crc_u8"));
    vec::Bytes(c, "body", q.body, c.bytes("body"));
}

void MassiveWrite(const vec::Case &c) {
    const std::vector<Packet> frames =
        silkroad::net::BuildMassive(uint16_t(c.num("inner_opcode_u16")), c.bytes("inner_body"), c.num("max_chunk_u16"));
    vec::Num(c, "frame count", uint32_t(frames.size()), uint32_t(std::stoul(c.text("frames"))));
    Multipart m;
    for (size_t i = 0; i < frames.size(); ++i) {
        vec::Num(c, Key("f", i, " opcode").c_str(), frames[i].opcode, 0x600d);
        vec::Bytes(c, Key("f", i, " body").c_str(), frames[i].body, c.bytes(Key("f", i, "_body")));
        vec::Bytes(c, Key("f", i, " frame").c_str(), frames[i].Frame(nullptr, false), c.bytes(Key("f", i, "_frame")));
        vec::True(c, Key("f", i, " fed").c_str(), m.Feed(frames[i]));
    }
    vec::True(c, "complete", m.Complete());
    const Packet inner = m.Take();
    vec::Num(c, "inner opcode", inner.opcode, c.num("inner_opcode_u16"));
    vec::Bytes(c, "inner body", inner.body, c.bytes("inner_body"));
}

void MassiveRead(const vec::Case &c) {
    Multipart m;
    for (size_t i = 0; c.has(Key("f", i, "_opcode_u16")); ++i) {
        Packet p;
        p.opcode = uint16_t(c.num(Key("f", i, "_opcode_u16")));
        p.body = c.bytes(Key("f", i, "_body"));
        vec::True(c, Key("f", i, " accepted or refused as listed").c_str(), m.Feed(p) == c.flag(Key("f", i, "_ok")));
    }
    vec::True(c, "complete", m.Complete() == c.flag("complete"));
    vec::Num(c, "discarded", uint32_t(m.discarded()), c.num("discarded_u8"));
    const Packet t = m.Take();
    vec::Num(c, "take opcode", t.opcode, c.num("take_opcode_u16"));
    vec::Bytes(c, "take body", t.body, c.bytes("take_body"));
}

} // namespace

int main() {
    const std::vector<vec::Case> cases = vec::Load("framing.txt");
    for (size_t i = 0; i < cases.size(); ++i) {
        const vec::Case &c = cases[i];
        const std::string kind = c.text("kind");
        if (kind == "count_sequence") CountSequence(c);
        else if (kind == "crc") Crc(c);
        else if (kind == "plain") Plain(c);
        else if (kind == "stamped") Stamped(c);
        else if (kind == "encrypted") Encrypted(c);
        else if (kind == "secure") Secure(c);
        else if (kind == "flagged") Flagged(c);
        else if (kind == "frame_size") FrameSize(c);
        else if (kind == "relay") Relay(c);
        else if (kind == "parse") Parse(c);
        else if (kind == "massive_write") MassiveWrite(c);
        else if (kind == "massive_read") MassiveRead(c);
        else vec::Fail(c.name, "unknown kind", kind, "a known kind");
    }
    return vec::Finish("vectors_framing", cases.size(), 95);
}
