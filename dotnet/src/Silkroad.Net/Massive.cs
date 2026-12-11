using System;
using System.Collections.Generic;

namespace Silkroad.Net
{
    /// <summary>
    /// Writer for the "massive" message: the way a module sends something bigger than one frame.
    /// <see cref="Multipart"/> is the matching reader.
    /// <code>
    /// announce  opcode 0x600D, body [01][chunk_count u16][inner opcode u16]
    /// data      opcode 0x600D, body [00][chunk bytes]   (chunk_count of them, in order)
    /// </code>
    /// An empty inner body is sent as one data frame holding only the 00 byte.
    /// </summary>
    public static class Massive
    {
        /// <summary>
        /// Returns the announce frame followed by the data frames (as packets, ready to <see cref="Packet.Frame"/>).
        /// <paramref name="maxChunk"/> is limited to 1..0x7ffe. Returns an empty list when the message would exceed
        /// <see cref="Multipart.MaxChunks"/> or <see cref="Multipart.MaxBytes"/>.
        /// </summary>
        public static List<Packet> Build(ushort innerOpcode, ReadOnlySpan<byte> innerBody, int maxChunk = 4096)
        {
            List<Packet> output = new List<Packet>();
            maxChunk = Math.Max(1, Math.Min(maxChunk, 0x7ffe));
            long chunks = innerBody.Length == 0 ? 1 : ((long)innerBody.Length + maxChunk - 1) / maxChunk;
            if (chunks > Multipart.MaxChunks || innerBody.Length > Multipart.MaxBytes)
            {
                return output;
            }

            Packet announce = new Packet { Opcode = Multipart.Opcode };
            announce.Body = new byte[]
            {
                0x01, (byte)chunks, (byte)(chunks >> 8), (byte)innerOpcode, (byte)(innerOpcode >> 8)
            };
            output.Add(announce);

            for (int i = 0; i < chunks; i++)
            {
                int begin = i * maxChunk;
                int end = Math.Min(innerBody.Length, begin + maxChunk);
                byte[] body = new byte[1 + (end - begin)];
                innerBody.Slice(begin, end - begin).CopyTo(new Span<byte>(body, 1, end - begin));
                output.Add(new Packet { Opcode = Multipart.Opcode, Body = body });
            }
            return output;
        }
    }
}
