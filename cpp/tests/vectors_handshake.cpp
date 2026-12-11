// Runs vectors/handshake.txt.
#include "silkroad/net/packet.h"
#include "silkroad/net/sro_security.h"
#include "vectors.h"

using silkroad::net::Packet;
using silkroad::net::ServerHandshakeState;
using silkroad::net::SroSecurity;
typedef std::vector<uint8_t> Bytes;

namespace {

Bytes Part(const Bytes &b, size_t from, size_t len) {
    return Bytes(b.begin() + from, b.begin() + from + len);
}

ServerHandshakeState StateOf(const vec::Case &c) {
    ServerHandshakeState st = {};
    st.g = c.num("g_u32");
    st.p = c.num("p_u32");
    st.x = c.num("x_u32");
    st.A = c.num("A_u32");
    const Bytes k = c.bytes("hs_key");
    for (size_t i = 0; i < 8 && i < k.size(); ++i) st.hs_key[i] = k[i];
    return st;
}

void SetupBody(const vec::Case &c) {
    const Bytes key = c.bytes("key");
    const Bytes material = c.bytes("material");
    const Bytes body = SroSecurity::BuildHandshakeSetup(
        uint8_t(c.num("flags_u8")), c.num("count_seed_u32"), c.num("crc_seed_u32"),
        key.empty() ? nullptr : key.data(), material.empty() ? nullptr : material.data(), material.size());
    vec::Bytes(c, "body", body, c.bytes("body"));
}

void ClientResponse(const vec::Case &c) {
    const Bytes hello = c.bytes("hello");
    SroSecurity client;
    vec::True(c, "hello accepted", client.BeginClientHandshakeForTest(hello.data(), hello.size(), c.num("y_u32")));
    vec::Bytes(c, "response", client.BuildClientResponse(), c.bytes("response"));
    const Bytes proof = c.bytes("server_proof");
    vec::True(c, "proof accepted", client.AcceptServerProof(proof.data(), proof.size()));
    vec::True(c, "ready after proof", client.encryption_ready());
}

void Full(const vec::Case &c) {
    const Bytes random = c.bytes("random");
    size_t pos = 0;
    bool overrun = false;
    const ServerHandshakeState st = SroSecurity::GenerateServerHandshake([&](uint8_t *out, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            if (pos < random.size()) out[i] = random[pos++]; else { out[i] = 0xee; overrun = true; }
        }
    });
    vec::True(c, "random stream long enough", !overrun);
    vec::Num(c, "random bytes used", uint32_t(pos), uint32_t(random.size()));
    vec::Num(c, "g", st.g, c.num("g_u32"));
    vec::Num(c, "p", st.p, c.num("p_u32"));
    vec::Num(c, "x", st.x, c.num("x_u32"));
    vec::Num(c, "A", st.A, c.num("A_u32"));
    vec::Bytes(c, "hs_key", Bytes(st.hs_key, st.hs_key + 8), c.bytes("hs_key"));
    const Bytes material = SroSecurity::ServerMaterial20(st);
    vec::Bytes(c, "material", material, c.bytes("material"));

    const Bytes key = c.bytes("key");
    const Bytes setup = SroSecurity::BuildHandshakeSetup(0x0e, c.num("count_seed_u32"), c.num("crc_seed_u32"),
                                                         key.data(), material.data(), material.size());
    vec::Bytes(c, "setup_body", setup, c.bytes("setup_body"));

    SroSecurity server;
    server.BeginServerHandshake(st);
    server.InitializeCount(c.num("count_seed_u32"));
    server.InitializeCrc(c.num("crc_seed_u32"));
    Packet hello;
    hello.opcode = 0x5000;
    hello.body = setup;
    vec::Bytes(c, "hello_frame", hello.Frame(nullptr, false), c.bytes("hello_frame"));

    SroSecurity client;
    vec::True(c, "client parses hello", client.BeginClientHandshakeForTest(setup.data(), setup.size(), c.num("client_y_u32")));
    const Bytes response = client.BuildClientResponse();
    vec::Bytes(c, "response_body", response, c.bytes("response_body"));
    vec::Num(c, "B", uint32_t(response[0]) | (uint32_t(response[1]) << 8) | (uint32_t(response[2]) << 16) | (uint32_t(response[3]) << 24), c.num("B_u32"));
    vec::Bytes(c, "client_signature", Part(response, 4, 8), c.bytes("client_signature"));
    vec::Num(c, "shared (server side)", SroSecurity::ModPow(c.num("B_u32"), st.x, st.p), c.num("shared_u32"));
    vec::Num(c, "shared (client side)", SroSecurity::ModPow(st.A, c.num("client_y_u32"), st.p), c.num("shared_u32"));
    Packet rp;
    rp.opcode = 0x5000;
    rp.body = response;
    vec::Bytes(c, "response_frame", rp.Frame(client, false), c.bytes("response_frame"));

    uint8_t sig[8] = {};
    vec::True(c, "server accepts response", server.AcceptClientResponse(response.data(), sig));
    vec::Bytes(c, "server_signature", Bytes(sig, sig + 8), c.bytes("server_signature"));
    Packet pp;
    pp.opcode = 0x5000;
    pp.body.push_back(0x10);
    pp.body.insert(pp.body.end(), sig, sig + 8);
    vec::Bytes(c, "proof_frame", pp.Frame(nullptr, false), c.bytes("proof_frame"));
    vec::True(c, "client accepts proof", client.AcceptServerProof(sig, 8));
    vec::True(c, "server ready", server.encryption_ready());
    vec::True(c, "client ready", client.encryption_ready());

    uint8_t sk[8] = {};
    SroSecurity::DeriveSessionKey(c.num("shared_u32"), st.A, c.num("B_u32"), st.hs_key, sk);
    vec::Bytes(c, "session_key", Bytes(sk, sk + 8), c.bytes("session_key"));

    Packet ack;
    ack.opcode = 0x9000;
    vec::Bytes(c, "ack_frame", ack.Frame(server, false), c.bytes("ack_frame"));
    Packet ident;
    ident.opcode = 0x2001;
    ident.body = Bytes{0x09, 0x00, 'S', 'R', '_', 'C', 'l', 'i', 'e', 'n', 't', 0x00};
    const Bytes ident_frame = ident.FrameEncrypted(client, client.NextCountByte(), 0);
    vec::Bytes(c, "ident_frame", ident_frame, c.bytes("ident_frame"));
    const Packet back = Packet::ParseEncrypted(ident_frame, server);
    vec::Num(c, "ident opcode on the server", back.opcode, 0x2001);
    vec::Bytes(c, "ident body on the server", back.body, ident.body);
}

void RejectResponse(const vec::Case &c) {
    SroSecurity server;
    server.BeginServerHandshake(StateOf(c));
    const Bytes response = c.bytes("response");
    uint8_t sig[8] = {};
    vec::True(c, "response refused", !server.AcceptClientResponse(response.data(), sig));
    vec::True(c, "no session key", !server.encryption_ready());
}

void RejectProof(const vec::Case &c) {
    const Bytes hello = c.bytes("hello");
    SroSecurity client;
    vec::True(c, "hello accepted", client.BeginClientHandshakeForTest(hello.data(), hello.size(), c.num("y_u32")));
    const Bytes proof = c.bytes("proof");
    vec::True(c, "proof refused", !client.AcceptServerProof(proof.empty() ? nullptr : proof.data(), proof.size()));
    vec::True(c, "no session key", !client.encryption_ready());
}

void RejectHello(const vec::Case &c) {
    const Bytes hello = c.bytes("hello");
    SroSecurity client;
    vec::True(c, "hello refused", !client.BeginClientHandshakeForTest(hello.empty() ? nullptr : hello.data(), hello.size(), 5));
}

} // namespace

int main() {
    const std::vector<vec::Case> cases = vec::Load("handshake.txt");
    for (size_t i = 0; i < cases.size(); ++i) {
        const vec::Case &c = cases[i];
        const std::string kind = c.text("kind");
        if (kind == "setup_body") SetupBody(c);
        else if (kind == "client_response") ClientResponse(c);
        else if (kind == "full") Full(c);
        else if (kind == "reject_response") RejectResponse(c);
        else if (kind == "reject_proof") RejectProof(c);
        else if (kind == "reject_hello") RejectHello(c);
        else vec::Fail(c.name, "unknown kind", kind, "a known kind");
    }
    return vec::Finish("vectors_handshake", cases.size(), 19);
}
