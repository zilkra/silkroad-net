using System;
using System.Security.Cryptography;
using System.Text;

namespace Silkroad.Net
{
    /// <summary>MD5 as Silkroad login servers use it: the lower case hex digest of a password.</summary>
    public static class Md5
    {
        /// <summary>Returns the lower case 32 character hex MD5 of the bytes.</summary>
        public static string Hex(ReadOnlySpan<byte> data)
        {
#if NET5_0_OR_GREATER
            Span<byte> digest = stackalloc byte[16];
            MD5.HashData(data, digest);
            return ToHex(digest);
#else
            using (MD5 md5 = MD5.Create())
            {
                return ToHex(md5.ComputeHash(data.ToArray()));
            }
#endif
        }

        /// <summary>MD5 of the UTF-8 bytes of <paramref name="text"/> (the same as ASCII for a password).</summary>
        public static string Hex(string text)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }
            return Hex(Encoding.UTF8.GetBytes(text));
        }

        private static string ToHex(ReadOnlySpan<byte> digest)
        {
            const string digits = "0123456789abcdef";
            char[] chars = new char[digest.Length * 2];
            for (int i = 0; i < digest.Length; i++)
            {
                chars[i * 2] = digits[digest[i] >> 4];
                chars[i * 2 + 1] = digits[digest[i] & 15];
            }
            return new string(chars);
        }
    }
}
