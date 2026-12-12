using System;
using System.Security.Cryptography;

namespace Silkroad.Net
{
    /// <summary>
    /// Fills the buffer with random bytes. The handshake draws all of its secret values through one of these;
    /// the default is the OS CSPRNG and tests pass a fixed byte stream to get a repeatable handshake.
    /// Draw order for <see cref="SroSecurity.GenerateServerHandshake(RandomBytesFn)"/>: 4 bytes (little endian)
    /// for each of the two primes, 4 bytes for the private exponent, then 8 bytes for the handshake key. A zero
    /// byte in the key and a zero exponent are redrawn, so a stream without zeros is consumed exactly: 20 bytes.
    /// The client side draws 4 bytes (little endian) for its private exponent, redrawn while it is zero.
    /// </summary>
    public delegate void RandomBytesFn(Span<byte> destination);

    /// <summary>
    /// Transport security of one connection: the count and crc byte generators, both sides of the 0x5000
    /// handshake, and the session Blowfish.
    /// </summary>
    public sealed class SroSecurity
    {
        private readonly RandomBytesFn _random;
        private readonly Blowfish _blowfish = new Blowfish();

        private byte _countCurrent;
        private byte _countA = 1;
        private byte _countB = 1;
        private uint[] _crcTable;
        private bool _encryptionReady;

        private ServerHandshakeState? _server;
        private uint _clientG;
        private uint _clientP;
        private uint _clientA;
        private uint _clientB;
        private uint _clientK;
        private readonly byte[] _clientHsKey = new byte[8];

        /// <param name="random">Source of the client's private exponent; null = the OS CSPRNG.</param>
        public SroSecurity(RandomBytesFn? random = null)
        {
            _random = random ?? DefaultRandom;
            _crcTable = BuildCrcTable(1);
        }

        public bool EncryptionReady => _encryptionReady;

        public Blowfish Blowfish => _blowfish;

        // ---- count and crc bytes ----

        public void InitializeCount(uint countSeed)
        {
            if (countSeed == 0)
            {
                countSeed = 0x9abfb3b6u;
            }

            byte[] bytes = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                countSeed = CountSeedStep(countSeed);
                bytes[i] = (byte)countSeed;
            }

            _countA = (byte)(bytes[0] ^ bytes[1]);
            if (_countA == 0)
            {
                _countA = 1;
            }
            _countB = (byte)(bytes[3] ^ bytes[2]);
            if (_countB == 0)
            {
                _countB = 1;
            }
            _countCurrent = (byte)(_countA ^ _countB);
        }

        public byte NextCountByte()
        {
            byte next = (byte)((byte)(~_countCurrent + _countA) * _countB);
            next = (byte)((next >> 4) ^ next);
            _countCurrent = next;
            return next;
        }

        /// <summary>Only the low byte of the seed counts, and a low byte of 0 counts as 1.</summary>
        public void InitializeCrc(uint crcSeed)
        {
            byte seed = (byte)crcSeed;
            _crcTable = BuildCrcTable(seed == 0 ? (byte)1 : seed);
        }

        /// <summary>The crc byte of <paramref name="data"/>. No data gives 0 (the vectors say so; a frame is never empty).</summary>
        public byte ComputeCrcByte(ReadOnlySpan<byte> data)
        {
            if (data.Length == 0)
            {
                return 0;
            }
            uint crc = 0xffffffffu;
            for (int i = 0; i < data.Length; i++)
            {
                crc = (crc >> 8) ^ _crcTable[(byte)(data[i] ^ crc)];
            }
            return (byte)((crc >> 24) + (crc >> 16) + (crc >> 8) + crc);
        }

        // ---- shared helpers ----

        /// <summary>base^exp mod mod. A modulus of 0 gives 1.</summary>
        public static uint ModPow(uint baseValue, uint exp, uint mod)
        {
            if (mod == 0)
            {
                return 1;
            }
            ulong result = 1;
            ulong factor = baseValue % mod;
            while (exp != 0)
            {
                if ((exp & 1u) != 0)
                {
                    result = (result * factor) % mod;
                }
                factor = (factor * factor) % mod;
                exp >>= 1;
            }
            return (uint)result;
        }

        /// <summary>The 8 byte key transform of the handshake, in place.</summary>
        public static void KeyTransform(Span<byte> key, uint value, byte keyByte)
        {
            for (int i = 0; i < 8; i++)
            {
                byte add = (byte)(value >> (8 * (i & 3)));
                key[i] = (byte)((key[i] + add + keyByte) ^ key[i]);
            }
        }

        public static byte[] ComputeClientSignature(uint sharedSecret, uint serverPublic, uint clientPublic, ReadOnlySpan<byte> hsKey)
        {
            byte[] proofKey = ComputeProofKey(sharedSecret, serverPublic, clientPublic);
            byte[] output = PackLe32Pair(clientPublic, serverPublic);
            KeyTransform(output, sharedSecret, (byte)(clientPublic & 0x07));
            Blowfish cipher = new Blowfish();
            cipher.SetKey(proofKey);
            cipher.Encode(output);
            return output;
        }

        public static byte[] ComputeServerSignature(uint sharedSecret, uint serverPublic, uint clientPublic, ReadOnlySpan<byte> hsKey)
        {
            byte[] proofKey = ComputeProofKey(sharedSecret, serverPublic, clientPublic);
            byte[] output = PackLe32Pair(serverPublic, clientPublic);
            KeyTransform(output, sharedSecret, (byte)(serverPublic & 0x07));
            Blowfish cipher = new Blowfish();
            cipher.SetKey(proofKey);
            cipher.Encode(output);
            return output;
        }

        /// <summary>The session key: the handshake key put through <see cref="KeyTransform"/> with the shared secret.</summary>
        public static byte[] DeriveSessionKey(uint sharedSecret, uint serverPublic, uint clientPublic, ReadOnlySpan<byte> hsKey)
        {
            byte[] output = new byte[8];
            hsKey.Slice(0, Math.Min(8, hsKey.Length)).CopyTo(output);
            KeyTransform(output, sharedSecret, 0x03);
            return output;
        }

        /// <summary>
        /// The server's 0x5000 hello body: flags, then (0x02) the 8 byte key, (0x04) count seed and crc seed,
        /// (0x08) 20 bytes of material. Missing key or material bytes are zero.
        /// </summary>
        public static byte[] BuildHandshakeSetup(byte flags, uint countSeed, uint crcSeed,
            ReadOnlySpan<byte> key = default, ReadOnlySpan<byte> serverMaterial = default)
        {
            byte[] body = new byte[1 + ((flags & 0x02) != 0 ? 8 : 0) + ((flags & 0x04) != 0 ? 8 : 0) + ((flags & 0x08) != 0 ? 20 : 0)];
            int pos = 0;
            body[pos++] = flags;
            if ((flags & 0x02) != 0)
            {
                for (int i = 0; i < 8; i++)
                {
                    body[pos++] = i < key.Length ? key[i] : (byte)0;
                }
            }
            if ((flags & 0x04) != 0)
            {
                WriteLe32(body, pos, countSeed);
                WriteLe32(body, pos + 4, crcSeed);
                pos += 8;
            }
            if ((flags & 0x08) != 0)
            {
                for (int i = 0; i < 20; i++)
                {
                    body[pos++] = i < serverMaterial.Length ? serverMaterial[i] : (byte)0;
                }
            }
            return body;
        }

        // ---- server side ----

        /// <summary>A server handshake with secrets from the OS CSPRNG.</summary>
        public static ServerHandshakeState GenerateServerHandshake()
        {
            return GenerateServerHandshake(DefaultRandom);
        }

        /// <summary>
        /// A server handshake whose secrets all come from <paramref name="randomBytes"/> (see <see cref="RandomBytesFn"/>
        /// for the draw order). g and p are positive primes with g below p.
        /// </summary>
        public static ServerHandshakeState GenerateServerHandshake(RandomBytesFn randomBytes)
        {
            if (randomBytes == null)
            {
                throw new ArgumentNullException(nameof(randomBytes));
            }
            uint a = GenerateHandshakePrime(randomBytes);
            uint b;
            do
            {
                b = GenerateHandshakePrime(randomBytes);
            }
            while (b == a);

            uint g = a < b ? a : b;
            uint p = a < b ? b : a;
            uint x;
            do
            {
                x = RandomU32(randomBytes) & 0x7fffffffu;
            }
            while (x == 0);

            byte[] hsKey = new byte[8];
            for (int i = 0; i < 8; i++)
            {
                hsKey[i] = RandomNonZeroByte(randomBytes);
            }
            return new ServerHandshakeState(hsKey, g, p, x, ModPow(g, x, p));
        }

        /// <summary>The 20 bytes of material of the hello: handshake key (8), then g, p and A (u32 each).</summary>
        public static byte[] ServerMaterial20(ServerHandshakeState state)
        {
            if (state == null)
            {
                throw new ArgumentNullException(nameof(state));
            }
            byte[] output = new byte[20];
            state.HsKey.CopyTo(output, 0);
            WriteLe32(output, 8, state.G);
            WriteLe32(output, 12, state.P);
            WriteLe32(output, 16, state.A);
            return output;
        }

        public void BeginServerHandshake(ServerHandshakeState state)
        {
            _server = state ?? throw new ArgumentNullException(nameof(state));
        }

        /// <summary>
        /// Checks the client's 12 byte response (B u32, then the client signature). On success writes the server's
        /// 8 byte proof signature to <paramref name="serverSigOut"/>, loads the session key and returns true.
        /// Any other length, a bad signature or a missing <see cref="BeginServerHandshake"/> gives false and
        /// leaves the session without a key.
        /// </summary>
        public bool AcceptClientResponse(ReadOnlySpan<byte> body12, Span<byte> serverSigOut)
        {
            if (_server == null || body12.Length != 12 || serverSigOut.Length < 8)
            {
                return false;
            }

            uint clientPublic = ReadLe32(body12, 0);
            uint shared = ModPow(clientPublic, _server.X, _server.P);
            byte[] hsKey = _server.HsKey;

            byte[] expected = ComputeClientSignature(shared, _server.A, clientPublic, hsKey);
            if (!Equal(body12.Slice(4, 8), expected))
            {
                return false;
            }

            ComputeServerSignature(shared, _server.A, clientPublic, hsKey).CopyTo(serverSigOut);
            _blowfish.SetKey(DeriveSessionKey(shared, _server.A, clientPublic, hsKey));
            _encryptionReady = true;
            return true;
        }

        /// <summary>Loads the first 8 bytes of a 12 byte body as the session key (a relay that is told the key). Other lengths give false.</summary>
        public bool HandleClientResponse(ReadOnlySpan<byte> body)
        {
            if (body.Length != 12)
            {
                return false;
            }
            _blowfish.SetKey(body.Slice(0, 8));
            _encryptionReady = true;
            return true;
        }

        // ---- client side ----

        /// <summary>Reads the server's hello (37 bytes, flags 0x0e) and picks a private exponent from the random source.</summary>
        public bool BeginClientHandshake(ReadOnlySpan<byte> serverHelloBody)
        {
            return BeginClientHandshakeForTest(serverHelloBody, 0);
        }

        /// <summary>As <see cref="BeginClientHandshake"/> with a fixed private exponent (0 = pick one at random).</summary>
        public bool BeginClientHandshakeForTest(ReadOnlySpan<byte> body, uint forcedY)
        {
            if (body.Length < 37 || body[0] != 0x0e)
            {
                return false;
            }

            uint countSeed = ReadLe32(body, 9);
            uint crcSeed = ReadLe32(body, 13);
            body.Slice(17, 8).CopyTo(_clientHsKey);
            _clientG = ReadLe32(body, 25);
            _clientP = ReadLe32(body, 29);
            _clientA = ReadLe32(body, 33);

            uint y = forcedY;
            while (y == 0)
            {
                y = RandomU32(_random) & 0x7fffffffu;
            }

            _clientB = ModPow(_clientG, y, _clientP);
            _clientK = ModPow(_clientA, y, _clientP);
            InitializeCount(countSeed);
            InitializeCrc(crcSeed);
            _encryptionReady = false;
            return true;
        }

        /// <summary>The 12 byte response: B (u32) and the client signature.</summary>
        public byte[] BuildClientResponse()
        {
            byte[] output = new byte[12];
            WriteLe32(output, 0, _clientB);
            ComputeClientSignature(_clientK, _clientA, _clientB, _clientHsKey).CopyTo(output, 4);
            return output;
        }

        /// <summary>Checks the server's proof (the 8 signature bytes; extra bytes are ignored). On success the session key is loaded.</summary>
        public bool AcceptServerProof(ReadOnlySpan<byte> body)
        {
            // p is 0 until BeginClientHandshake: anybody can compute the proof for that state.
            if (body.Length < 8 || _clientP == 0)
            {
                return false;
            }
            byte[] expected = ComputeServerSignature(_clientK, _clientA, _clientB, _clientHsKey);
            if (!Equal(body.Slice(0, 8), expected))
            {
                return false;
            }
            _blowfish.SetKey(DeriveSessionKey(_clientK, _clientA, _clientB, _clientHsKey));
            _encryptionReady = true;
            return true;
        }

        /// <summary>Loads a known 8 byte session key and marks the session ready.</summary>
        public void SetSessionKey(ReadOnlySpan<byte> key)
        {
            if (key.Length < 8)
            {
                throw new ArgumentException("The session key is 8 bytes.", nameof(key));
            }
            _blowfish.SetKey(key.Slice(0, 8));
            _encryptionReady = true;
        }

        // ---- internals ----

        private static void DefaultRandom(Span<byte> destination)
        {
            RandomNumberGenerator.Fill(destination);
        }

        private static bool Equal(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        {
            // No early exit: the comparison takes the same time wherever the signatures differ.
            int diff = a.Length ^ b.Length;
            for (int i = 0; i < a.Length && i < b.Length; i++)
            {
                diff |= a[i] ^ b[i];
            }
            return diff == 0;
        }

        private static byte[] ComputeProofKey(uint shared, uint serverPublic, uint clientPublic)
        {
            byte[] key = PackLe32Pair(serverPublic, clientPublic);
            KeyTransform(key, shared, (byte)(shared & 0x03));
            return key;
        }

        private static uint[] BuildCrcTable(byte seed)
        {
            uint polynomial = CrcPolynomials.Words[seed];
            uint[] table = new uint[256];
            for (int value = 0; value < 256; value++)
            {
                uint crc = (uint)value;
                for (int bit = 0; bit < 8; bit++)
                {
                    crc = (crc & 1u) != 0 ? (crc >> 1) ^ polynomial : crc >> 1;
                }
                table[value] = crc;
            }
            return table;
        }

        private static uint CountSeedStep(uint seed)
        {
            for (int round = 0; round < 32; round++)
            {
                uint feedback = seed;
                feedback = (feedback >> 2) ^ seed;
                feedback = (feedback >> 2) ^ seed;
                feedback = (feedback >> 1) ^ seed;
                feedback = (feedback >> 1) ^ seed;
                feedback = feedback >> 1;
                feedback ^= seed;
                seed = (((seed >> 1) | (seed << 31)) & 0xfffffffeu) | (feedback & 1u);
            }
            return seed;
        }

        private static bool IsPrimeU32(uint value)
        {
            uint[] smallPrimes = { 2, 3, 5, 7, 11 };
            foreach (uint prime in smallPrimes)
            {
                if (value == prime)
                {
                    return true;
                }
                if (value < 2 || value % prime == 0)
                {
                    return false;
                }
            }

            uint oddPart = value - 1;
            int powerOfTwo = 0;
            while ((oddPart & 1u) == 0)
            {
                oddPart >>= 1;
                powerOfTwo++;
            }

            // These Miller-Rabin bases classify every 32-bit integer.
            foreach (uint b in smallPrimes)
            {
                uint residue = ModPow(b, oddPart, value);
                if (residue == 1 || residue == value - 1)
                {
                    continue;
                }
                bool probablePrime = false;
                for (int round = 1; round < powerOfTwo; round++)
                {
                    residue = (uint)((ulong)residue * residue % value);
                    if (residue == value - 1)
                    {
                        probablePrime = true;
                        break;
                    }
                }
                if (!probablePrime)
                {
                    return false;
                }
            }
            return true;
        }

        private static uint GenerateHandshakePrime(RandomBytesFn randomBytes)
        {
            // Start from a positive odd candidate and advance by two until it is prime.
            uint candidate = (RandomU32(randomBytes) & 0x7fffffffu) | 1u;
            if (candidate < 3)
            {
                candidate = 3;
            }
            while (!IsPrimeU32(candidate))
            {
                candidate = candidate >= 0x7ffffffdu ? 3u : candidate + 2;
            }
            return candidate;
        }

        private static uint RandomU32(RandomBytesFn randomBytes)
        {
            Span<byte> b = stackalloc byte[4];
            randomBytes(b);
            return ReadLe32(b, 0);
        }

        private static byte RandomNonZeroByte(RandomBytesFn randomBytes)
        {
            Span<byte> b = stackalloc byte[1];
            do
            {
                randomBytes(b);
            }
            while (b[0] == 0);
            return b[0];
        }

        private static byte[] PackLe32Pair(uint low, uint high)
        {
            byte[] output = new byte[8];
            WriteLe32(output, 0, low);
            WriteLe32(output, 4, high);
            return output;
        }

        private static uint ReadLe32(ReadOnlySpan<byte> b, int o)
        {
            return b[o] | ((uint)b[o + 1] << 8) | ((uint)b[o + 2] << 16) | ((uint)b[o + 3] << 24);
        }

        private static void WriteLe32(byte[] b, int o, uint v)
        {
            b[o] = (byte)v;
            b[o + 1] = (byte)(v >> 8);
            b[o + 2] = (byte)(v >> 16);
            b[o + 3] = (byte)(v >> 24);
        }
    }
}
