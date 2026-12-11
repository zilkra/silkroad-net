using System;

namespace Silkroad.Net
{
    /// <summary>
    /// One Silkroad packet and its wire frame: size u16 (low 15 bits = body length, 0x8000 = secure flag),
    /// opcode u16, count u8, crc u8, body. A secure frame holds an encrypted region instead
    /// (opcode, count, crc, body, zero padding up to a multiple of 8).
    /// </summary>
    public sealed class Packet
    {
        /// <summary>
        /// The largest body a frame can carry (15 bit size field; bit 15 is the secure flag). The <c>Frame*</c>
        /// builders refuse a longer body: they return an empty array (a built frame is never empty) and leave the
        /// count generator untouched.
        /// </summary>
        public const int MaxBodySize = 0x7fff;

        public ushort Opcode { get; set; }

        public byte[] Body { get; set; } = Array.Empty<byte>();

        /// <summary>The frame's transport count byte as received. 0 for packets built locally.</summary>
        public byte Count { get; set; }

        /// <summary>The frame's transport crc byte as received. 0 for packets built locally.</summary>
        public byte Crc { get; set; }

        /// <summary>
        /// True when the size field carried the 0x8000 flag (a secure frame). The parsers decrypt or copy
        /// the body, so a relay that forwards the packet sets the flag again by itself.
        /// </summary>
        public bool Encrypted { get; set; }

        /// <summary>
        /// Reads a plain frame. A frame shorter than 6 bytes gives an empty packet. A body cut short is read up
        /// to the end of the data, bytes after the body are ignored and the 0x8000 bit is masked off.
        /// </summary>
        public static Packet Parse(ReadOnlySpan<byte> frame)
        {
            Packet packet = new Packet();
            if (frame.Length < 6)
            {
                return packet;
            }

            int bodySize = ReadLe16(frame, 0) & 0x7fff;
            packet.Opcode = ReadLe16(frame, 2);
            packet.Count = frame[4];
            packet.Crc = frame[5];
            int copy = Math.Min(bodySize, frame.Length - 6);
            packet.Body = frame.Slice(6, copy).ToArray();
            return packet;
        }

        /// <summary>
        /// Reads a frame that may be encrypted: a frame without the 0x8000 flag is parsed as plain, one with it is
        /// decrypted with the session key. An inconsistent frame gives an empty packet.
        /// </summary>
        public static Packet ParseEncrypted(ReadOnlySpan<byte> frame, SroSecurity security)
        {
            if (security == null)
            {
                throw new ArgumentNullException(nameof(security));
            }
            Packet packet = new Packet();
            if (frame.Length < 2)
            {
                return packet;
            }

            int sizeField = ReadLe16(frame, 0);
            int bodySize = sizeField & 0x7fff;
            if ((sizeField & 0x8000) == 0)
            {
                return Parse(frame);
            }

            int encryptedSize = RoundUp8(4 + bodySize);
            if (frame.Length != 2 + encryptedSize)
            {
                return packet;
            }

            byte[] region = frame.Slice(2).ToArray();
            security.Blowfish.Decode(region);
            if (region.Length < 4 || bodySize > region.Length - 4)
            {
                return new Packet();
            }

            packet.Opcode = ReadLe16(region, 0);
            packet.Count = region[2];
            packet.Crc = region[3];
            packet.Body = new byte[bodySize];
            Array.Copy(region, 4, packet.Body, 0, bodySize);
            packet.Encrypted = true;
            return packet;
        }

        /// <summary>
        /// Reads a relayed secure frame: size | 0x8000, opcode, count, crc, body, zero padding up to a multiple of 8,
        /// with a PLAINTEXT body. Without the flag the frame is parsed as plain. A short or inconsistent frame
        /// gives an empty packet.
        /// </summary>
        public static Packet ParseSecureRelay(ReadOnlySpan<byte> frame)
        {
            Packet packet = new Packet();
            if (frame.Length < 6)
            {
                return packet;
            }
            int sizeField = ReadLe16(frame, 0);
            if ((sizeField & 0x8000) == 0)
            {
                return Parse(frame);
            }
            int bodySize = sizeField & 0x7fff;
            if (frame.Length != 2 + RoundUp8(4 + bodySize))
            {
                return packet;
            }
            packet.Opcode = ReadLe16(frame, 2);
            packet.Count = frame[4];
            packet.Crc = frame[5];
            packet.Body = frame.Slice(6, bodySize).ToArray();
            packet.Encrypted = true;
            return packet;
        }

        /// <summary>
        /// Builds a frame. With <paramref name="security"/> the count byte is taken from its generator and the crc
        /// byte is computed over the frame (crc byte set to 0). With <paramref name="encrypted"/> the 0x8000 flag is
        /// set and, when security is given, ONLY the body is enciphered (whole 8 byte blocks, no padding, opcode,
        /// count and crc stay in the clear). No parser of this library reads that layout back; it exists for
        /// diagnostic tools. For a real secure frame use <see cref="FrameSecure"/> or <see cref="FrameEncrypted"/>.
        /// A body over <see cref="MaxBodySize"/> gives an empty array.
        /// </summary>
        public byte[] Frame(SroSecurity? security = null, bool encrypted = false)
        {
            if (Body.Length > MaxBodySize)
            {
                return Array.Empty<byte>();
            }
            int bodySize = Body.Length;
            byte[] frame = new byte[6 + bodySize];
            WriteLe16(frame, 0, (ushort)(bodySize | (encrypted ? 0x8000 : 0)));
            WriteLe16(frame, 2, Opcode);
            Array.Copy(Body, 0, frame, 6, bodySize);

            if (security != null)
            {
                if (encrypted && bodySize != 0)
                {
                    security.Blowfish.Encode(new Span<byte>(frame, 6, bodySize));
                }
                frame[4] = security.NextCountByte();
                frame[5] = 0;
                frame[5] = security.ComputeCrcByte(frame);
            }
            return frame;
        }

        /// <summary>
        /// Builds a secure frame with the given count and crc bytes: size | 0x8000, then the Blowfish encrypted region
        /// (opcode, count, crc, body, zero padding up to a multiple of 8). <see cref="ParseEncrypted"/> reads it back.
        /// A body over <see cref="MaxBodySize"/> gives an empty array.
        /// </summary>
        public byte[] FrameEncrypted(SroSecurity security, byte count, byte crc)
        {
            if (security == null)
            {
                throw new ArgumentNullException(nameof(security));
            }
            if (Body.Length > MaxBodySize)
            {
                return Array.Empty<byte>();
            }
            int bodySize = Body.Length;
            byte[] region = new byte[RoundUp8(4 + bodySize)];
            region[0] = (byte)Opcode;
            region[1] = (byte)(Opcode >> 8);
            region[2] = count;
            region[3] = crc;
            Array.Copy(Body, 0, region, 4, bodySize);
            security.Blowfish.Encode(region);

            byte[] frame = new byte[2 + region.Length];
            WriteLe16(frame, 0, (ushort)(bodySize | 0x8000));
            Array.Copy(region, 0, frame, 2, region.Length);
            return frame;
        }

        /// <summary>
        /// Builds a stamped secure frame: the layout of <see cref="FrameEncrypted"/>, with the count byte taken from
        /// the count generator of <paramref name="security"/> and the crc byte computed by it. The crc covers the
        /// plaintext frame (size | 0x8000, opcode, count, crc byte 0, body), the way the plain path does. A client uses
        /// it for requests a server only accepts in secure form. A body over <see cref="MaxBodySize"/> gives an empty
        /// array and the count generator does not advance.
        /// </summary>
        public byte[] FrameSecure(SroSecurity security)
        {
            if (security == null)
            {
                throw new ArgumentNullException(nameof(security));
            }
            if (Body.Length > MaxBodySize)
            {
                return Array.Empty<byte>();
            }
            byte[] plain = new byte[6 + Body.Length];
            WriteLe16(plain, 0, (ushort)(Body.Length | 0x8000));
            WriteLe16(plain, 2, Opcode);
            plain[4] = security.NextCountByte();
            plain[5] = 0;
            Array.Copy(Body, 0, plain, 6, Body.Length);
            byte crc = security.ComputeCrcByte(plain);
            return FrameEncrypted(security, plain[4], crc);
        }

        private static ushort ReadLe16(ReadOnlySpan<byte> b, int o)
        {
            return (ushort)(b[o] | (b[o + 1] << 8));
        }

        private static void WriteLe16(byte[] b, int o, ushort v)
        {
            b[o] = (byte)v;
            b[o + 1] = (byte)(v >> 8);
        }

        private static int RoundUp8(int v)
        {
            return (v + 7) & ~7;
        }
    }
}
