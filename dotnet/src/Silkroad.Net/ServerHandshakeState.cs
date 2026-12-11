using System;

namespace Silkroad.Net
{
    /// <summary>The server side secrets of one handshake: key, generator g, prime p, private x and public A = g^x mod p.</summary>
    public sealed class ServerHandshakeState
    {
        private readonly byte[] _hsKey;

        public ServerHandshakeState(ReadOnlySpan<byte> hsKey, uint g, uint p, uint x, uint a)
        {
            _hsKey = new byte[8];
            hsKey.Slice(0, Math.Min(8, hsKey.Length)).CopyTo(_hsKey);
            G = g;
            P = p;
            X = x;
            A = a;
        }

        /// <summary>The 8 byte handshake key (a copy).</summary>
        public byte[] HsKey => (byte[])_hsKey.Clone();

        public uint G { get; }
        public uint P { get; }
        public uint X { get; }
        public uint A { get; }
    }
}
