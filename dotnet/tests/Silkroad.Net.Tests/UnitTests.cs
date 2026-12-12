using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Silkroad.Net.Tests
{
    public class BlowfishTests
    {
        [Fact]
        public void InitialStateTableHoldsTheStandardWords()
        {
            uint[] w = BlowfishInitialState.Words;
            Assert.Equal(18 + 4 * 256, w.Length);
            Assert.Equal(BlowfishInitialState.WordCount, w.Length);
            Assert.Equal(0x243f6a88u, w[0]);                  // first P word (the digits of pi)
            Assert.Equal(0x85a308d3u, w[1]);
            Assert.Equal(0x8979fb1bu, w[17]);                 // last P word
            Assert.Equal(0xd1310ba6u, w[18]);                 // first word of S-box 1
            Assert.Equal(0x4b7a70e9u, w[18 + 256]);           // first word of S-box 2
            Assert.Equal(0xe93d5a68u, w[18 + 512]);           // first word of S-box 3
            Assert.Equal(0x3a39ce37u, w[18 + 768]);           // first word of S-box 4
            Assert.Equal(0x3ac372e6u, w[w.Length - 1]);       // last word of S-box 4
        }

        [Fact]
        public void EmptyKeyLeavesTheUnkeyedState()
        {
            Blowfish a = new Blowfish();
            Blowfish b = new Blowfish();
            b.SetKey(new byte[] { 1, 2, 3, 4 });
            b.SetKey(ReadOnlySpan<byte>.Empty);
            uint l1 = 1, r1 = 2, l2 = 1, r2 = 2;
            a.EncodeBlock(ref l1, ref r1);
            b.EncodeBlock(ref l2, ref r2);
            Assert.Equal((l1, r1), (l2, r2));
        }

        [Fact]
        public void BytesPastTheLastWholeBlockAreLeftAlone()
        {
            Blowfish bf = new Blowfish();
            bf.SetKey(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
            byte[] data = Enumerable.Range(1, 21).Select(i => (byte)i).ToArray();
            byte[] original = (byte[])data.Clone();
            bf.Encode(data);
            Assert.NotEqual(original.Take(16), data.Take(16));
            Assert.Equal(original.Skip(16), data.Skip(16));
            bf.Decode(data);
            Assert.Equal(original, data);
        }

        [Fact]
        public void LongKeyAndManyBlocksRoundTrip()
        {
            Blowfish bf = new Blowfish();
            bf.SetKey(Enumerable.Range(0, 56).Select(i => (byte)(i * 7)).ToArray());
            byte[] data = Enumerable.Range(0, 800).Select(i => (byte)(i * 13)).ToArray();
            byte[] original = (byte[])data.Clone();
            bf.Encode(data);
            Assert.NotEqual(original, data);
            bf.Decode(data);
            Assert.Equal(original, data);
        }
    }

    public class Md5Tests
    {
        [Fact]
        public void KnownPasswordDigest()
        {
            Assert.Equal("5f4dcc3b5aa765d61d8327deb882cf99", Md5.Hex("password"));
            Assert.Equal(Md5.Hex("password"), Md5.Hex(new byte[] { 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64 }));
        }

        [Fact]
        public void EmptyInputAndNull()
        {
            Assert.Equal("d41d8cd98f00b204e9800998ecf8427e", Md5.Hex(ReadOnlySpan<byte>.Empty));
            Assert.Throws<ArgumentNullException>(() => Md5.Hex((string)null!));
        }
    }

    public class PacketTests
    {
        [Fact]
        public void PlainFrameRoundTrip()
        {
            Packet p = new Packet { Opcode = 0x2001, Body = new byte[] { 1, 2, 3 } };
            byte[] frame = p.Frame();
            Assert.Equal(new byte[] { 3, 0, 0x01, 0x20, 0, 0, 1, 2, 3 }, frame);
            Packet q = Packet.Parse(frame);
            Assert.Equal(p.Opcode, q.Opcode);
            Assert.Equal(p.Body, q.Body);
        }

        [Fact]
        public void CrcOfNoDataIsZeroWhateverTheSeed()
        {
            SroSecurity s = new SroSecurity();
            s.InitializeCrc(0x85);
            Assert.Equal(0, s.ComputeCrcByte(ReadOnlySpan<byte>.Empty));
            Assert.Equal(0, s.ComputeCrcByte(new byte[0]));
            Assert.Equal(0, s.ComputeCrcByte(new byte[4].AsSpan(0, 0)));
        }

        [Fact]
        public void BodyOfTheMaximumSizeFitsOneByteMoreDoesNot()
        {
            Packet p = new Packet { Opcode = 1, Body = new byte[Packet.MaxBodySize] };
            Assert.Equal(6 + Packet.MaxBodySize, p.Frame().Length);
            p.Body = new byte[Packet.MaxBodySize + 1];
            Assert.Empty(p.Frame());
            Assert.Empty(p.FrameEncrypted(new SroSecurity(), 0, 0));
            SroSecurity s = new SroSecurity();
            Assert.Empty(p.FrameSecure(s));
            Assert.Empty(p.Frame(s));
        }

        [Fact]
        public void StampedFrameCarriesTheCountAndCrcOfTheGenerators()
        {
            SroSecurity s = new SroSecurity();
            s.InitializeCount(0x7f);
            s.InitializeCrc(6);
            SroSecurity expected = new SroSecurity();
            expected.InitializeCount(0x7f);
            expected.InitializeCrc(6);

            byte[] frame = new Packet { Opcode = 0x5000, Body = new byte[] { 9, 8, 7 } }.Frame(s);
            Assert.Equal(expected.NextCountByte(), frame[4]);
            byte[] zeroed = (byte[])frame.Clone();
            zeroed[5] = 0;
            Assert.Equal(expected.ComputeCrcByte(zeroed), frame[5]);
        }

        [Fact]
        public void SecureFlagWithoutCipherSetsTheBitOnly()
        {
            byte[] frame = new Packet { Opcode = 0x3000, Body = new byte[] { 5 } }.Frame(null, true);
            Assert.Equal(0x8001, frame[0] | (frame[1] << 8));
            Assert.Equal(5, frame[6]);
        }

        [Fact]
        public void EncryptedRoundTripKeepsTheTransportBytes()
        {
            SroSecurity s = new SroSecurity();
            s.SetSessionKey(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
            Packet p = new Packet { Opcode = 0x7001, Body = Enumerable.Range(0, 11).Select(i => (byte)i).ToArray() };
            byte[] frame = p.FrameEncrypted(s, 0xab, 0xcd);
            Assert.Equal(2 + 16, frame.Length);
            Packet q = Packet.ParseEncrypted(frame, s);
            Assert.Equal(p.Opcode, q.Opcode);
            Assert.Equal(0xab, q.Count);
            Assert.Equal(0xcd, q.Crc);
            Assert.Equal(p.Body, q.Body);
            Assert.True(q.Encrypted);
        }

        [Fact]
        public void ShortAndInconsistentInputGivesAnEmptyPacket()
        {
            SroSecurity s = new SroSecurity();
            foreach (Packet q in new[]
            {
                Packet.Parse(new byte[5]),
                Packet.ParseEncrypted(new byte[1], s),
                Packet.ParseEncrypted(new byte[] { 0x01, 0x80, 1, 2, 3 }, s),
                Packet.ParseSecureRelay(new byte[5]),
                Packet.ParseSecureRelay(new byte[] { 0x01, 0x80, 1, 0, 0, 0, 9 }),
            })
            {
                Assert.Equal(0, q.Opcode);
                Assert.Empty(q.Body);
                Assert.False(q.Encrypted);
            }
        }

        [Fact]
        public void NullSecurityIsRefused()
        {
            Assert.Throws<ArgumentNullException>(() => Packet.ParseEncrypted(new byte[8], null!));
            Assert.Throws<ArgumentNullException>(() => new Packet().FrameEncrypted(null!, 0, 0));
        }
    }

    public class MassiveTests
    {
        [Fact]
        public void LargeMessageRoundTripsThroughFramesAndTheReader()
        {
            byte[] inner = Enumerable.Range(0, 20000).Select(i => (byte)(i * 31)).ToArray();
            List<Packet> frames = Massive.Build(0x3013, inner);
            Assert.Equal(1 + 5, frames.Count);     // 20000 / 4096 = 5 data frames
            Multipart m = new Multipart();
            foreach (Packet f in frames)
            {
                // through the wire form, like a real receiver
                Assert.True(m.Feed(Packet.Parse(f.Frame())));
            }
            Assert.True(m.Complete);
            Packet t = m.Take();
            Assert.Equal((ushort)0x3013, t.Opcode);
            Assert.Equal(inner, t.Body);
            Assert.False(m.Complete);
            Assert.Equal(0, m.Take().Opcode);
        }

        [Fact]
        public void ChunkSizeIsClamped()
        {
            Assert.Equal(1 + 3, Massive.Build(1, new byte[] { 1, 2, 3 }, 0).Count);          // 0 -> 1 byte chunks
            Assert.Equal(1 + 1, Massive.Build(1, new byte[3], 100000).Count);               // one big chunk
        }

        [Fact]
        public void TooManyChunksOrBytesGivesNothing()
        {
            Assert.Empty(Massive.Build(1, new byte[Multipart.MaxChunks + 1], 1));
            Assert.Empty(Massive.Build(1, new byte[Multipart.MaxBytes + 1], 0x7ffe));
            Assert.Equal(1 + Multipart.MaxChunks, Massive.Build(1, new byte[Multipart.MaxChunks], 1).Count);
        }

        [Fact]
        public void ReaderCountsDiscardedHalfBuiltMessages()
        {
            Multipart m = new Multipart();
            Packet announce = new Packet { Opcode = 0x600d, Body = new byte[] { 1, 2, 0, 0x11, 0x22 } };
            Assert.True(m.Feed(announce));
            Assert.True(m.Feed(new Packet { Opcode = 0x600d, Body = new byte[] { 0, 7 } }));
            Assert.False(m.Complete);
            Assert.Equal(0, m.Take().Opcode);
            Assert.True(m.Feed(announce));      // second announce while one is half built
            Assert.Equal(1, m.Discarded);
            Assert.False(m.Feed(new Packet { Opcode = 0x1234, Body = new byte[] { 0, 1 } }));
        }
    }

    public class HandshakeTests
    {
        private static bool IsPrime(uint v)
        {
            if (v < 2) return false;
            for (ulong d = 2; d * d <= v; d++)
            {
                if (v % d == 0) return false;
            }
            return true;
        }

        private static RandomBytesFn Stream(byte[] data, int[] position)
        {
            return destination =>
            {
                for (int i = 0; i < destination.Length; i++)
                {
                    destination[i] = position[0] < data.Length ? data[position[0]++] : (byte)0xee;
                }
            };
        }

        [Fact]
        public void ServerHandshakeDrawsFromTheInjectedSource()
        {
            byte[] stream = { 0x39, 0x5a, 0x34, 0x12, 0x4f, 0x77, 0x21, 0x5e, 0x6b, 0x01,
                              0x00, 0x07, 0xa3, 0xb2, 0x3d, 0x0d, 0xf6, 0x9f, 0xc6, 0x1f };
            int[] pos = { 0 };
            ServerHandshakeState st = SroSecurity.GenerateServerHandshake(Stream(stream, pos));
            Assert.Equal(20, pos[0]);
            Assert.True(st.G < st.P);
            Assert.True(IsPrime(st.G) && IsPrime(st.P));
            Assert.Equal(0x0700016bu, st.X);
            Assert.Equal(stream.Skip(12).ToArray(), st.HsKey);
            Assert.Equal(SroSecurity.ModPow(st.G, st.X, st.P), st.A);

            int[] pos2 = { 0 };
            ServerHandshakeState again = SroSecurity.GenerateServerHandshake(Stream(stream, pos2));
            Assert.Equal((st.G, st.P, st.X, st.A), (again.G, again.P, again.X, again.A));
        }

        [Fact]
        public void AZeroKeyByteIsDrawnAgain()
        {
            byte[] stream = { 0x39, 0x5a, 0x34, 0x12, 0x4f, 0x77, 0x21, 0x5e, 0x6b, 0x01, 0x00,
                              0x07, 0xa3, 0x00, 0xb2, 0x3d, 0x0d, 0xf6, 0x9f, 0xc6, 0x1f };
            int[] pos = { 0 };
            ServerHandshakeState st = SroSecurity.GenerateServerHandshake(Stream(stream, pos));
            Assert.Equal(21, pos[0]);
            Assert.Equal(0xa3, st.HsKey[0]);
            Assert.Equal(0xb2, st.HsKey[1]);
        }

        [Fact]
        public void DefaultRandomSourceGivesDifferentPrimeHandshakes()
        {
            ServerHandshakeState a = SroSecurity.GenerateServerHandshake();
            ServerHandshakeState b = SroSecurity.GenerateServerHandshake();
            Assert.True(a.G < a.P && b.G < b.P);
            Assert.True(IsPrime(a.G) && IsPrime(a.P));
            Assert.NotEqual(0u, a.X);
            Assert.NotEqual(a.HsKey, b.HsKey);
        }

        [Fact]
        public void ClientExponentComesFromTheInjectedSourceAndZeroIsRedrawn()
        {
            ServerHandshakeState st = SroSecurity.GenerateServerHandshake();
            byte[] hello = SroSecurity.BuildHandshakeSetup(0x0e, 0x1111, 0x2222, new byte[8], SroSecurity.ServerMaterial20(st));
            int[] pos = { 0 };
            byte[] stream = { 0, 0, 0, 0, 0x2a, 0, 0, 0x80 };     // zero, then 0x8000002a -> masked to 0x2a
            SroSecurity client = new SroSecurity(Stream(stream, pos));
            Assert.True(client.BeginClientHandshake(hello));
            Assert.Equal(8, pos[0]);
            byte[] response = client.BuildClientResponse();
            Assert.Equal(SroSecurity.ModPow(st.G, 0x2a, st.P), BitConverter.ToUInt32(response, 0));
        }

        [Fact]
        public void FullHandshakeWithRandomSourcesGivesMatchingSessionKeys()
        {
            ServerHandshakeState st = SroSecurity.GenerateServerHandshake();
            byte[] hello = SroSecurity.BuildHandshakeSetup(0x0e, 0xdeadbeef, 0x01020304, new byte[8], SroSecurity.ServerMaterial20(st));
            SroSecurity server = new SroSecurity();
            server.BeginServerHandshake(st);
            SroSecurity client = new SroSecurity();
            Assert.True(client.BeginClientHandshake(hello));
            byte[] sig = new byte[8];
            Assert.True(server.AcceptClientResponse(client.BuildClientResponse(), sig));
            Assert.True(client.AcceptServerProof(sig));

            Packet p = new Packet { Opcode = 0x2001, Body = new byte[] { 1, 2, 3, 4, 5 } };
            Packet q = Packet.ParseEncrypted(p.FrameEncrypted(client, 1, 2), server);
            Assert.Equal(p.Opcode, q.Opcode);
            Assert.Equal(p.Body, q.Body);
        }

        [Fact]
        public void ClientRefusesAProofWithoutBegin()
        {
            SroSecurity client = new SroSecurity();
            Assert.False(client.AcceptServerProof(SroSecurity.ComputeServerSignature(0, 0, 0, new byte[8])));
            Assert.False(client.EncryptionReady);
        }

        [Fact]
        public void ServerRefusesWithoutBeginAndOnWrongLength()
        {
            SroSecurity server = new SroSecurity();
            Assert.False(server.AcceptClientResponse(new byte[12], new byte[8]));
            server.BeginServerHandshake(SroSecurity.GenerateServerHandshake());
            Assert.False(server.AcceptClientResponse(new byte[11], new byte[8]));
            Assert.False(server.AcceptClientResponse(new byte[13], new byte[8]));
            Assert.False(server.AcceptClientResponse(new byte[12], new byte[7]));
            Assert.False(server.EncryptionReady);
        }

        [Fact]
        public void ModPowEdgeCases()
        {
            Assert.Equal(1u, SroSecurity.ModPow(5, 3, 0));
            Assert.Equal(1u, SroSecurity.ModPow(5, 0, 7));
            Assert.Equal(4u, SroSecurity.ModPow(2, 2, 7));
            Assert.Equal(0u, SroSecurity.ModPow(14, 3, 7));
            // 32-bit operands whose product does not fit 32 bits
            Assert.Equal((uint)System.Numerics.BigInteger.ModPow(0xfffffffa, 0xffffffff, 0xfffffffb), SroSecurity.ModPow(0xfffffffa, 0xffffffff, 0xfffffffb));
        }

        [Fact]
        public void HandleClientResponseLoadsTheFirstEightBytesAsKey()
        {
            SroSecurity s = new SroSecurity();
            Assert.False(s.HandleClientResponse(new byte[11]));
            Assert.False(s.EncryptionReady);
            Assert.True(s.HandleClientResponse(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0 }));
            Assert.True(s.EncryptionReady);
        }
    }

    [Collection("NetLog")]
    public class NetLogTests
    {
        [Fact]
        public void SilentWithoutASinkAndDeliversWithOne()
        {
            List<(NetLogLevel, string)> seen = new List<(NetLogLevel, string)>();
            NetLog.SetSink(null);
            NetLog.Write(NetLogLevel.Info, "nobody listens");
            Assert.Null(NetLog.GetSink());

            NetLogSink sink = (level, message) => seen.Add((level, message));
            NetLog.SetSink(sink);
            try
            {
                Assert.Same(sink, NetLog.GetSink());
                NetLog.Write(NetLogLevel.Info, "hello");
                NetLog.Write(NetLogLevel.Error, new string('x', 2000));
                Assert.Equal(2, seen.Count);
                Assert.Equal((NetLogLevel.Info, "hello"), seen[0]);
                Assert.Equal(NetLogLevel.Error, seen[1].Item1);
                Assert.Equal(NetLog.MaxMessageLength, seen[1].Item2.Length);
            }
            finally
            {
                NetLog.SetSink(null);
            }
            NetLog.Write(NetLogLevel.Warn, "dropped");
            Assert.Equal(2, seen.Count);
        }
    }
}
