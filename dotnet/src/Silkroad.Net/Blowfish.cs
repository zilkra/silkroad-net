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
            uint[] seed = PiTable.Words;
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

    /// <summary>
    /// The Blowfish initial state: the first 18 + 4 * 256 32-bit words of the fractional part of pi.
    /// They are computed once with Machin's formula in fixed point, so no table has to be typed in.
    /// </summary>
    internal static class PiTable
    {
        public const int WordCount = 18 + 4 * 256;

        public static readonly uint[] Words = Compute();

        private static uint[] Compute()
        {
            // Fixed point, big-endian words: index 0 is the integer part, the rest is the fraction.
            // Two guard words keep the rounding error of the last series terms out of the result.
            int len = 1 + WordCount + 2;
            uint[] pi = new uint[len];

            // pi = 16 * atan(1/5) - 4 * atan(1/239)
            uint[] a = ArcTanInverse(5, len);
            uint[] b = ArcTanInverse(239, len);
            MulSmall(a, 16);
            MulSmall(b, 4);
            Copy(a, pi);
            Subtract(pi, b);

            uint[] words = new uint[WordCount];
            Array.Copy(pi, 1, words, 0, WordCount);
            return words;
        }

        // atan(1/n) = sum (-1)^k / ((2k+1) n^(2k+1))
        private static uint[] ArcTanInverse(uint n, int len)
        {
            uint[] sum = new uint[len];
            uint[] power = new uint[len];   // 1 / n^(2k+1)
            uint[] term = new uint[len];
            power[0] = 1;
            DivSmall(power, n);
            uint n2 = n * n;

            for (uint k = 0; ; k++)
            {
                Copy(power, term);
                DivSmall(term, 2 * k + 1);
                if (IsZero(term))
                {
                    break;
                }
                if ((k & 1) == 0)
                {
                    Add(sum, term);
                }
                else
                {
                    Subtract(sum, term);
                }
                DivSmall(power, n2);
            }
            return sum;
        }

        private static int FirstNonZero(uint[] x)
        {
            int i = 0;
            while (i < x.Length && x[i] == 0)
            {
                i++;
            }
            return i;
        }

        // The series terms shrink quickly, so most of their leading words are zero: start at the first word that is not.
        private static void DivSmall(uint[] x, uint d)
        {
            ulong rem = 0;
            for (int i = FirstNonZero(x); i < x.Length; i++)
            {
                ulong cur = (rem << 32) | x[i];
                x[i] = (uint)(cur / d);
                rem = cur % d;
            }
        }

        private static void MulSmall(uint[] x, uint m)
        {
            ulong carry = 0;
            for (int i = x.Length - 1; i >= 0; i--)
            {
                ulong cur = (ulong)x[i] * m + carry;
                x[i] = (uint)cur;
                carry = cur >> 32;
            }
        }

        private static void Add(uint[] x, uint[] y)
        {
            int first = FirstNonZero(y);
            ulong carry = 0;
            for (int i = x.Length - 1; i >= 0 && (i >= first || carry != 0); i--)
            {
                ulong cur = (ulong)x[i] + y[i] + carry;
                x[i] = (uint)cur;
                carry = cur >> 32;
            }
        }

        private static void Subtract(uint[] x, uint[] y)
        {
            int first = FirstNonZero(y);
            long borrow = 0;
            for (int i = x.Length - 1; i >= 0 && (i >= first || borrow != 0); i--)
            {
                long cur = (long)x[i] - y[i] - borrow;
                borrow = cur < 0 ? 1 : 0;
                x[i] = (uint)cur;
            }
        }

        private static bool IsZero(uint[] x)
        {
            for (int i = 0; i < x.Length; i++)
            {
                if (x[i] != 0)
                {
                    return false;
                }
            }
            return true;
        }

        private static void Copy(uint[] from, uint[] to)
        {
            Array.Copy(from, to, from.Length);
        }
    }
}
