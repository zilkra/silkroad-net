using System;

namespace Silkroad.Net
{
    /// <summary>
    /// Blowfish in the Silkroad byte order: whole 8-byte blocks, each 32-bit half little-endian in the
    /// buffer. Bytes past the last whole block are left alone.
    /// </summary>
    public sealed class Blowfish
    {
        private const int PCount = 18;
        private const int SBoxCount = 4;
        private const int SBoxSize = 256;

        private readonly uint[] _p = new uint[PCount];
        private readonly uint[] _s = new uint[SBoxCount * SBoxSize];

        public Blowfish()
        {
            LoadInitialState();
        }

        /// <summary>Runs the key schedule. An empty key leaves the initial (unkeyed) state.</summary>
        public void SetKey(ReadOnlySpan<byte> key)
        {
            LoadInitialState();
            if (key.Length == 0)
            {
                return;
            }

            int keyIndex = 0;
            for (int i = 0; i < PCount; i++)
            {
                uint word = 0;
                for (int b = 0; b < 4; b++)
                {
                    word = (word << 8) | key[keyIndex];
                    keyIndex = (keyIndex + 1) % key.Length;
                }
                _p[i] ^= word;
            }

            uint left = 0;
            uint right = 0;
            for (int i = 0; i < PCount; i += 2)
            {
                EncodeBlock(ref left, ref right);
                _p[i] = left;
                _p[i + 1] = right;
            }
            for (int i = 0; i < _s.Length; i += 2)
            {
                EncodeBlock(ref left, ref right);
                _s[i] = left;
                _s[i + 1] = right;
            }
        }

        public void EncodeBlock(ref uint left, ref uint right)
        {
            uint l = left;
            uint r = right;
            for (int i = 0; i < 16; i++)
            {
                l ^= _p[i];
                r ^= F(l);
                uint t = l; l = r; r = t;
            }
            { uint t = l; l = r; r = t; }
            r ^= _p[16];
            l ^= _p[17];
            left = l;
            right = r;
        }

        public void DecodeBlock(ref uint left, ref uint right)
        {
            uint l = left;
            uint r = right;
            for (int i = 17; i > 1; i--)
            {
                l ^= _p[i];
                r ^= F(l);
                uint t = l; l = r; r = t;
            }
            { uint t = l; l = r; r = t; }
            r ^= _p[1];
            l ^= _p[0];
            left = l;
            right = r;
        }

        /// <summary>Encrypts every whole 8-byte block of <paramref name="data"/> in place.</summary>
        public void Encode(Span<byte> data)
        {
            for (int offset = 0; offset + 8 <= data.Length; offset += 8)
            {
                uint left = ReadLe32(data, offset);
                uint right = ReadLe32(data, offset + 4);
                EncodeBlock(ref left, ref right);
                WriteLe32(data, offset, left);
                WriteLe32(data, offset + 4, right);
            }
        }

        /// <summary>Decrypts every whole 8-byte block of <paramref name="data"/> in place.</summary>
        public void Decode(Span<byte> data)
        {
            for (int offset = 0; offset + 8 <= data.Length; offset += 8)
            {
                uint left = ReadLe32(data, offset);
                uint right = ReadLe32(data, offset + 4);
                DecodeBlock(ref left, ref right);
                WriteLe32(data, offset, left);
                WriteLe32(data, offset + 4, right);
            }
        }

        private uint F(uint value)
        {
            return ((_s[value >> 24] + _s[SBoxSize + ((value >> 16) & 0xff)])
                    ^ _s[2 * SBoxSize + ((value >> 8) & 0xff)])
                   + _s[3 * SBoxSize + (value & 0xff)];
        }

        private void LoadInitialState()
        {
            uint[] seed = BlowfishInitialState.Words;
            Array.Copy(seed, 0, _p, 0, PCount);
            Array.Copy(seed, PCount, _s, 0, _s.Length);
        }

        private static uint ReadLe32(ReadOnlySpan<byte> d, int o)
        {
            return d[o] | ((uint)d[o + 1] << 8) | ((uint)d[o + 2] << 16) | ((uint)d[o + 3] << 24);
        }

        private static void WriteLe32(Span<byte> d, int o, uint v)
        {
            d[o] = (byte)v;
            d[o + 1] = (byte)(v >> 8);
            d[o + 2] = (byte)(v >> 16);
            d[o + 3] = (byte)(v >> 24);
        }
    }
}
