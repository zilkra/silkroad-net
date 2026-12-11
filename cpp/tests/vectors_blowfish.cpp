// Runs vectors/blowfish.txt.
#include "silkroad/net/blowfish.h"
#include "vectors.h"

int main() {
    const std::vector<vec::Case> cases = vec::Load("blowfish.txt");
    for (size_t i = 0; i < cases.size(); ++i) {
        const vec::Case &c = cases[i];
        const std::string kind = c.text("kind");
        const std::vector<uint8_t> key = c.bytes("key");
        silkroad::net::Blowfish bf;
        bf.SetKey(key.data(), key.size());
        if (kind == "block") {
            uint32_t left = c.num("left_u32");
            uint32_t right = c.num("right_u32");
            bf.EncodeBlock(left, right);
            vec::Num(c, "cipher_left", left, c.num("cipher_left_u32"));
            vec::Num(c, "cipher_right", right, c.num("cipher_right_u32"));
            bf.DecodeBlock(left, right);
            vec::Num(c, "decoded_left", left, c.num("left_u32"));
            vec::Num(c, "decoded_right", right, c.num("right_u32"));
        } else if (kind == "buffer") {
            std::vector<uint8_t> data = c.bytes("plain");
            bf.Encode(data.data(), data.size());
            vec::Bytes(c, "encoded", data, c.bytes("cipher"));
            bf.Decode(data.data(), data.size());
            vec::Bytes(c, "decoded", data, c.bytes("plain"));
        } else {
            vec::Fail(c.name, "unknown kind", kind, "block or buffer");
        }
    }
    return vec::Finish("vectors_blowfish", cases.size(), 30);
}
