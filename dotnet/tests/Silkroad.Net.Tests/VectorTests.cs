using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Silkroad.Net.Tests
{
    /// <summary>Runs every case of every vectors/*.txt file.</summary>
    public class VectorTests
    {
        // ---- the files must be found and hold what the C++ runners expect ----

        [Theory]
        [InlineData("blowfish.txt", 30)]
        [InlineData("md5.txt", 15)]
        [InlineData("handshake.txt", 19)]
        [InlineData("framing.txt", 95)]
        public void FileHoldsEnoughCases(string file, int minimum)
        {
            Assert.True(VectorFile.Load(file).Count >= minimum);
        }

        public static IEnumerable<object[]> BlowfishNames() => VectorFile.Names("blowfish.txt");
        public static IEnumerable<object[]> Md5Names() => VectorFile.Names("md5.txt");
        public static IEnumerable<object[]> HandshakeNames() => VectorFile.Names("handshake.txt");
        public static IEnumerable<object[]> FramingNames() => VectorFile.Names("framing.txt");

        // ---- blowfish.txt ----

        [Theory]
        [MemberData(nameof(BlowfishNames))]
        public void BlowfishVectors(string name)
        {
            VectorCase c = VectorFile.Find("blowfish.txt", name);
            Blowfish bf = new Blowfish();
            bf.SetKey(c.Bytes("key"));
            switch (c.Text("kind"))
            {
                case "block":
                {
                    uint left = c.Num("left_u32");
                    uint right = c.Num("right_u32");
                    bf.EncodeBlock(ref left, ref right);
                    Assert.Equal(c.Num("cipher_left_u32"), left);
                    Assert.Equal(c.Num("cipher_right_u32"), right);
                    bf.DecodeBlock(ref left, ref right);
                    Assert.Equal(c.Num("left_u32"), left);
                    Assert.Equal(c.Num("right_u32"), right);
                    break;
                }
                case "buffer":
                {
                    byte[] data = c.Bytes("plain");
                    bf.Encode(data);
                    Assert.Equal(c.Bytes("cipher"), data);
                    bf.Decode(data);
                    Assert.Equal(c.Bytes("plain"), data);
                    break;
                }
                default:
                    throw new Xunit.Sdk.XunitException("unknown kind " + c.Text("kind"));
            }
        }

        // ---- md5.txt ----

        [Theory]
        [MemberData(nameof(Md5Names))]
        public void Md5Vectors(string name)
        {
            VectorCase c = VectorFile.Find("md5.txt", name);
            byte[] msg = c.Bytes("msg");
            Assert.Equal(c.Text("md5"), Net.Md5.Hex(msg));
            if (msg.All(b => b < 0x80))
            {
                Assert.Equal(c.Text("md5"), Net.Md5.Hex(System.Text.Encoding.ASCII.GetString(msg)));
            }
        }

        // ---- handshake.txt ----

        [Theory]
        [MemberData(nameof(HandshakeNames))]
        public void HandshakeVectors(string name)
        {
            VectorCase c = VectorFile.Find("handshake.txt", name);
            switch (c.Text("kind"))
            {
                case "setup_body": SetupBody(c); break;
                case "client_response": ClientResponse(c); break;
                case "full": Full(c); break;
                case "reject_response": RejectResponse(c); break;
                case "reject_proof": RejectProof(c); break;
                case "reject_hello": RejectHello(c); break;
                default: throw new Xunit.Sdk.XunitException("unknown kind " + c.Text("kind"));
            }
        }

        private static void SetupBody(VectorCase c)
        {
            byte[] body = SroSecurity.BuildHandshakeSetup((byte)c.Num("flags_u8"), c.Num("count_seed_u32"),
                c.Num("crc_seed_u32"), c.Bytes("key"), c.Bytes("material"));
            Assert.Equal(c.Bytes("body"), body);
        }

        private static void ClientResponse(VectorCase c)
        {
            byte[] hello = c.Bytes("hello");
            SroSecurity client = new SroSecurity();
            Assert.True(client.BeginClientHandshakeForTest(hello, c.Num("y_u32")));
            Assert.Equal(c.Bytes("response"), client.BuildClientResponse());
            Assert.True(client.AcceptServerProof(c.Bytes("server_proof")));
            Assert.True(client.EncryptionReady);
        }

        private static void Full(VectorCase c)
        {
            byte[] random = c.Bytes("random");
            int pos = 0;
            bool overrun = false;
            ServerHandshakeState st = SroSecurity.GenerateServerHandshake(destination =>
            {
                for (int i = 0; i < destination.Length; i++)
                {
                    if (pos < random.Length) destination[i] = random[pos++]; else { destination[i] = 0xee; overrun = true; }
                }
            });
            Assert.False(overrun);
            Assert.Equal(random.Length, pos);
            Assert.Equal(c.Num("g_u32"), st.G);
            Assert.Equal(c.Num("p_u32"), st.P);
            Assert.Equal(c.Num("x_u32"), st.X);
            Assert.Equal(c.Num("A_u32"), st.A);
            Assert.Equal(c.Bytes("hs_key"), st.HsKey);
            byte[] material = SroSecurity.ServerMaterial20(st);
            Assert.Equal(c.Bytes("material"), material);

            byte[] setup = SroSecurity.BuildHandshakeSetup(0x0e, c.Num("count_seed_u32"), c.Num("crc_seed_u32"), c.Bytes("key"), material);
            Assert.Equal(c.Bytes("setup_body"), setup);

            SroSecurity server = new SroSecurity();
            server.BeginServerHandshake(st);
            server.InitializeCount(c.Num("count_seed_u32"));
            server.InitializeCrc(c.Num("crc_seed_u32"));
            Packet hello = new Packet { Opcode = 0x5000, Body = setup };
            Assert.Equal(c.Bytes("hello_frame"), hello.Frame());

            SroSecurity client = new SroSecurity();
            Assert.True(client.BeginClientHandshakeForTest(setup, c.Num("client_y_u32")));
            byte[] response = client.BuildClientResponse();
            Assert.Equal(c.Bytes("response_body"), response);
            Assert.Equal(c.Num("B_u32"), BitConverter.ToUInt32(response, 0));
            Assert.Equal(c.Bytes("client_signature"), response.Skip(4).ToArray());
            Assert.Equal(c.Num("shared_u32"), SroSecurity.ModPow(c.Num("B_u32"), st.X, st.P));
            Assert.Equal(c.Num("shared_u32"), SroSecurity.ModPow(st.A, c.Num("client_y_u32"), st.P));
            Packet rp = new Packet { Opcode = 0x5000, Body = response };
            Assert.Equal(c.Bytes("response_frame"), rp.Frame(client));

            byte[] sig = new byte[8];
            Assert.True(server.AcceptClientResponse(response, sig));
            Assert.Equal(c.Bytes("server_signature"), sig);
            Packet pp = new Packet { Opcode = 0x5000, Body = new byte[] { 0x10 }.Concat(sig).ToArray() };
            Assert.Equal(c.Bytes("proof_frame"), pp.Frame());
            Assert.True(client.AcceptServerProof(sig));
            Assert.True(server.EncryptionReady);
            Assert.True(client.EncryptionReady);

            Assert.Equal(c.Bytes("session_key"), SroSecurity.DeriveSessionKey(c.Num("shared_u32"), st.A, c.Num("B_u32"), st.HsKey));

            Packet ack = new Packet { Opcode = 0x9000 };
            Assert.Equal(c.Bytes("ack_frame"), ack.Frame(server));
            Packet ident = new Packet
            {
                Opcode = 0x2001,
                Body = new byte[] { 0x09, 0x00, (byte)'S', (byte)'R', (byte)'_', (byte)'C', (byte)'l', (byte)'i', (byte)'e', (byte)'n', (byte)'t', 0x00 }
            };
            byte[] identFrame = ident.FrameEncrypted(client, client.NextCountByte(), 0);
            Assert.Equal(c.Bytes("ident_frame"), identFrame);
            Packet back = Packet.ParseEncrypted(identFrame, server);
            Assert.Equal((ushort)0x2001, back.Opcode);
            Assert.Equal(ident.Body, back.Body);
        }

        private static ServerHandshakeState StateOf(VectorCase c)
        {
            return new ServerHandshakeState(c.Bytes("hs_key"), c.Num("g_u32"), c.Num("p_u32"), c.Num("x_u32"), c.Num("A_u32"));
        }

        private static void RejectResponse(VectorCase c)
        {
            SroSecurity server = new SroSecurity();
            server.BeginServerHandshake(StateOf(c));
            Assert.False(server.AcceptClientResponse(c.Bytes("response"), new byte[8]));
            Assert.False(server.EncryptionReady);
        }

        private static void RejectProof(VectorCase c)
        {
            SroSecurity client = new SroSecurity();
            Assert.True(client.BeginClientHandshakeForTest(c.Bytes("hello"), c.Num("y_u32")));
            Assert.False(client.AcceptServerProof(c.Bytes("proof")));
            Assert.False(client.EncryptionReady);
        }

        private static void RejectHello(VectorCase c)
        {
            SroSecurity client = new SroSecurity();
            Assert.False(client.BeginClientHandshakeForTest(c.Bytes("hello"), 5));
        }

        // ---- framing.txt ----

        [Theory]
        [MemberData(nameof(FramingNames))]
        public void FramingVectors(string name)
        {
            VectorCase c = VectorFile.Find("framing.txt", name);
            switch (c.Text("kind"))
            {
                case "count_sequence": CountSequence(c); break;
                case "crc": Crc(c); break;
                case "plain": Plain(c); break;
                case "stamped": Stamped(c); break;
                case "encrypted": Encrypted(c); break;
                case "secure": Secure(c); break;
                case "flagged": Flagged(c); break;
                case "frame_size": FrameSize(c); break;
                case "relay": Relay(c); break;
                case "parse": Parse(c); break;
                case "massive_write": MassiveWrite(c); break;
                case "massive_read": MassiveRead(c); break;
                default: throw new Xunit.Sdk.XunitException("unknown kind " + c.Text("kind"));
            }
        }

        private static void CountSequence(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.InitializeCount(c.Num("count_seed_u32"));
            byte[] counts = new byte[8];
            for (int i = 0; i < 8; i++) counts[i] = s.NextCountByte();
            Assert.Equal(c.Bytes("counts"), counts);
        }

        private static void Crc(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.InitializeCrc(c.Num("crc_seed_u32"));
            Assert.Equal((byte)c.Num("crc_u8"), s.ComputeCrcByte(c.Bytes("data")));
        }

        private static void Plain(VectorCase c)
        {
            Packet p = new Packet { Opcode = (ushort)c.Num("opcode_u16"), Body = c.Bytes("body") };
            Assert.Equal(c.Bytes("frame"), p.Frame());
            Packet q = Packet.Parse(c.Bytes("frame"));
            Assert.Equal(p.Opcode, q.Opcode);
            Assert.Equal(p.Body, q.Body);
            Assert.Equal(0, q.Count);
            Assert.Equal(0, q.Crc);
            Assert.False(q.Encrypted);
        }

        private static void Stamped(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.InitializeCount(c.Num("count_seed_u32"));
            s.InitializeCrc(c.Num("crc_seed_u32"));
            for (int i = 0; c.Has("p" + i + "_opcode_u16"); i++)
            {
                Packet p = new Packet { Opcode = (ushort)c.Num("p" + i + "_opcode_u16"), Body = c.Bytes("p" + i + "_body") };
                Assert.Equal(c.Bytes("p" + i + "_frame"), p.Frame(s));
                Packet q = Packet.Parse(c.Bytes("p" + i + "_frame"));
                Assert.Equal((byte)c.Num("p" + i + "_count_u8"), q.Count);
                Assert.Equal((byte)c.Num("p" + i + "_crc_u8"), q.Crc);
                Assert.Equal(p.Body, q.Body);
            }
        }

        private static void Encrypted(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.SetSessionKey(c.Bytes("key"));
            Packet p = new Packet { Opcode = (ushort)c.Num("opcode_u16"), Body = c.Bytes("body") };
            Assert.Equal(c.Bytes("frame"), p.FrameEncrypted(s, (byte)c.Num("count_u8"), (byte)c.Num("crc_u8")));
            Packet q = Packet.ParseEncrypted(c.Bytes("frame"), s);
            Assert.Equal(p.Opcode, q.Opcode);
            Assert.Equal((byte)c.Num("count_u8"), q.Count);
            Assert.Equal((byte)c.Num("crc_u8"), q.Crc);
            Assert.Equal(p.Body, q.Body);
            Assert.True(q.Encrypted);
        }

        private static void Secure(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.SetSessionKey(c.Bytes("key"));
            s.InitializeCount(c.Num("count_seed_u32"));
            s.InitializeCrc(c.Num("crc_seed_u32"));
            for (int i = 0; c.Has("p" + i + "_opcode_u16"); i++)
            {
                Packet p = new Packet { Opcode = (ushort)c.Num("p" + i + "_opcode_u16"), Body = c.Bytes("p" + i + "_body") };
                Assert.Equal(c.Bytes("p" + i + "_frame"), p.FrameSecure(s));
                Packet q = Packet.ParseEncrypted(c.Bytes("p" + i + "_frame"), s);
                Assert.Equal(p.Opcode, q.Opcode);
                Assert.Equal((byte)c.Num("p" + i + "_count_u8"), q.Count);
                Assert.Equal((byte)c.Num("p" + i + "_crc_u8"), q.Crc);
                Assert.Equal(p.Body, q.Body);
                Assert.True(q.Encrypted);
            }
        }

        private static void Flagged(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.SetSessionKey(c.Bytes("key"));
            s.InitializeCount(c.Num("count_seed_u32"));
            s.InitializeCrc(c.Num("crc_seed_u32"));
            Packet p = new Packet { Opcode = (ushort)c.Num("opcode_u16"), Body = c.Bytes("body") };
            switch (c.Text("mode"))
            {
                case "flag_only": Assert.Equal(c.Bytes("frame"), p.Frame(null, true)); break;
                case "body_enciphered": Assert.Equal(c.Bytes("frame"), p.Frame(s, true)); break;
                default: throw new Xunit.Sdk.XunitException("unknown mode " + c.Text("mode"));
            }
        }

        private static void FrameSize(VectorCase c)
        {
            SroSecurity s = new SroSecurity();
            s.SetSessionKey(c.Bytes("key"));
            s.InitializeCount(c.Num("count_seed_u32"));
            s.InitializeCrc(c.Num("crc_seed_u32"));
            int len = (int)c.Num("body_len_u16");
            Packet p = new Packet { Opcode = 0x7777, Body = new byte[len] };
            for (int i = 0; i < len; i++) p.Body[i] = (byte)(i * 31 + 7);
            byte[] frame;
            switch (c.Text("mode"))
            {
                case "plain": frame = p.Frame(); break;
                case "flagged": frame = p.Frame(s, true); break;
                case "stamped": frame = p.Frame(s); break;
                case "encrypted": frame = p.FrameEncrypted(s, (byte)c.Num("count_u8"), (byte)c.Num("crc_u8")); break;
                case "secure": frame = p.FrameSecure(s); break;
                default: throw new Xunit.Sdk.XunitException("unknown mode " + c.Text("mode"));
            }
            bool ok = c.Text("result") == "ok";
            Assert.Equal(!ok, frame.Length == 0);
            Assert.Equal((byte)c.Num("next_count_u8"), s.NextCountByte());
            if (!ok)
            {
                return;
            }
            Assert.Equal((int)c.Num("frame_len_u32"), frame.Length);
            Assert.Equal(c.Bytes("frame_head"), frame.AsSpan(0, 16).ToArray());
            Assert.Equal(c.Bytes("frame_tail"), frame.AsSpan(frame.Length - 16).ToArray());
        }

        private static void Relay(VectorCase c)
        {
            Packet q = Packet.ParseSecureRelay(c.Bytes("frame"));
            Assert.Equal((ushort)c.Num("opcode_u16"), q.Opcode);
            Assert.Equal((byte)c.Num("count_u8"), q.Count);
            Assert.Equal((byte)c.Num("crc_u8"), q.Crc);
            Assert.Equal(c.Bytes("body"), q.Body);
            Assert.True(q.Encrypted);
        }

        private static void Parse(VectorCase c)
        {
            byte[] frame = c.Bytes("frame");
            SroSecurity s = new SroSecurity();
            byte[] key = c.Bytes("key");
            if (key.Length != 0) s.SetSessionKey(key);
            Packet q;
            switch (c.Text("mode"))
            {
                case "plain": q = Packet.Parse(frame); break;
                case "encrypted": q = Packet.ParseEncrypted(frame, s); break;
                case "relay": q = Packet.ParseSecureRelay(frame); break;
                default: throw new Xunit.Sdk.XunitException("unknown mode " + c.Text("mode"));
            }
            if (c.Text("result") == "empty")
            {
                Assert.Equal(0, q.Opcode);
                Assert.Empty(q.Body);
                return;
            }
            Assert.Equal((ushort)c.Num("opcode_u16"), q.Opcode);
            Assert.Equal((byte)c.Num("count_u8"), q.Count);
            Assert.Equal((byte)c.Num("crc_u8"), q.Crc);
            Assert.Equal(c.Bytes("body"), q.Body);
        }

        private static void MassiveWrite(VectorCase c)
        {
            List<Packet> frames = Massive.Build((ushort)c.Num("inner_opcode_u16"), c.Bytes("inner_body"), (int)c.Num("max_chunk_u16"));
            Assert.Equal(int.Parse(c.Text("frames")), frames.Count);
            Multipart m = new Multipart();
            for (int i = 0; i < frames.Count; i++)
            {
                Assert.Equal(0x600d, frames[i].Opcode);
                Assert.Equal(c.Bytes("f" + i + "_body"), frames[i].Body);
                Assert.Equal(c.Bytes("f" + i + "_frame"), frames[i].Frame());
                Assert.True(m.Feed(frames[i]));
            }
            Assert.True(m.Complete);
            Packet inner = m.Take();
            Assert.Equal((ushort)c.Num("inner_opcode_u16"), inner.Opcode);
            Assert.Equal(c.Bytes("inner_body"), inner.Body);
        }

        private static void MassiveRead(VectorCase c)
        {
            Multipart m = new Multipart();
            for (int i = 0; c.Has("f" + i + "_opcode_u16"); i++)
            {
                Packet p = new Packet { Opcode = (ushort)c.Num("f" + i + "_opcode_u16"), Body = c.Bytes("f" + i + "_body") };
                Assert.Equal(c.Flag("f" + i + "_ok"), m.Feed(p));
            }
            Assert.Equal(c.Flag("complete"), m.Complete);
            Assert.Equal((int)c.Num("discarded_u8"), m.Discarded);
            Packet t = m.Take();
            Assert.Equal((ushort)c.Num("take_opcode_u16"), t.Opcode);
            Assert.Equal(c.Bytes("take_body"), t.Body);
        }
    }
}
