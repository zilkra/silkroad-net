// Runs vectors/md5.txt.
#include "silkroad/net/md5.h"
#include "vectors.h"

int main() {
    const std::vector<vec::Case> cases = vec::Load("md5.txt");
    for (size_t i = 0; i < cases.size(); ++i) {
        const vec::Case &c = cases[i];
        const std::vector<uint8_t> msg = c.bytes("msg");
        vec::Text(c, "md5", silkroad::net::Md5Hex(msg.data(), msg.size()), c.text("md5"));
        vec::Text(c, "md5 (string overload)", silkroad::net::Md5Hex(std::string(msg.begin(), msg.end())), c.text("md5"));
    }
    return vec::Finish("vectors_md5", cases.size(), 15);
}
