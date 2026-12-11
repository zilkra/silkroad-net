namespace Silkroad.Net
{
    /// <summary>The 256 CRC polynomials of the frame crc byte, one per crc seed (32-bit words, little-endian bytes).</summary>
    internal static class CrcPolynomials
    {
        private const string Hex =
            "b1d68b96963007772c610eeeba51099919c46d078ff46a7035a563e9a395649e3288db0ea4b8dc791ee9d5e088d9d2972b4cb609bd7cb17e072db8e7911dbf90" +
            "6410b71df220b06a4871b1f3de41be8c7dd4da1aebe4dd6d51b5d4f4c785d38356986c13c0a86b647af962fdecc9658a4f5c0114d96c0663633d0ffaf50d088d" +
            "c8206e3b5e10694ce44160d5727167a2d1e4033c47d4044bfd850dd26bb50aa5faa8b5356c98b242d6c9bbdb40f9bcace36cd832755cdf45cf0dd6dc593dd1ab" +
            "ac30d9263a00de518051d7c81661d0bfb5f4b42123c4b3569995bacf0fa5b7b89eb802280888055fb2d9ecc624e90bb1877c6f2f114c6858ab1d61c13d2d66b6" +
            "9041dc760671db01bc20d2982a10d5ef8985b1711fb5b606a5e4bf9f33d4b8e8a2c9077834f9a00f8ea8099618980ee1bb0d6a7f2d3d6d08976c6491015c63e6" +
            "f4516b6b62616c1cd83065854e0062f2ed95066c7ba5011bc1f4088257c40ff5c6d9b06350e9b712eab8be8b7c88b9fcdf1ddd62492dda15f37cd38c654cd4fb" +
            "5861b24dce51b53a7400bca3e230bbd441a5df4ad795d83d6dc4d1a4fbf4d6d36ae96943fcd96e34468867add0b860da732d0444e51d03335f4c0aaac97c0ddd" +
            "3c710550aa41022710100bbe86200cc925b56857b3856f2009d466b99fe461ce0ef9de5e08c9d9292298d0b0b4a857c7173db359810db43e3b5cbdb7ad6cbac0" +
            "2083b8edb6b3bf9a0ce2b6039ad2b1743947d5eaaf77d29d1526db048316dc73120b63e3843b64943e6a6d0da85a6a7a0bcf0ee49dff099327ae000ab19e077d" +
            "44930ff0d2a2088768f2011efec206695d5762f7cb67658071366c19e7066b6e761bd4fee02bd3895a7ada10cc4add676fdfb9f9f9efbe8e43beb717d58eb060" +
            "e8a3d6d67e93d1a1c4c2d83852f2df4ff167bbd16757bca6dd06b53f4b36b248da2b0dd84c1b0aaff64a0336607a0441c3ef60df55df67a8ef8e6e31790e6946" +
            "8cb351cb1a8363bca0d26f2536e2685295770ccc03470bbbb91402222f260555be3bb6c5280bbdb2925ab42b046ab35ca7ffd7c231cfd0b58b9ed92c1daede5b" +
            "b072649b26f2e3ec9ca36a750a936d02a906099c3f360eeb85680772130700058248bf95147ab8e2ae2bb17b381bb60c9b8ed2920dbed5e5b7efdc7c21dfdb0b" +
            "94d2d38642e2d4f1f8b3dd686e83da1fcd16be815b26b9f6e177b06f7747b718e05a0888706a0ff1ca3b06665c0b0111ff9e658f69ae62f8d3ff6b6145cf6c16" +
            "78e20aa0eed20dd75483044ec2b30339612667a7f71660d04d476949db776e3e4a6ad1aedc5ad6d9660bdf40f03bd83753aebca9c59ebbde7fcfb247e9ffb530" +
            "1cf9bdbd8acdbaca309eb353a6a3bc24053bd0baa306d7cde957de54bf67d9232e7266b3b84a61c4021b385d942b6f2b37becbb4a18eccc31bdf0d5a8ded022d";

        public static readonly uint[] Words = Parse();

        private static uint[] Parse()
        {
            uint[] words = new uint[Hex.Length / 8];
            for (int w = 0; w < words.Length; w++)
            {
                uint value = 0;
                for (int b = 3; b >= 0; b--)
                {
                    value = (value << 8) | (uint)((Nibble(Hex[(w * 4 + b) * 2]) << 4) | Nibble(Hex[(w * 4 + b) * 2 + 1]));
                }
                words[w] = value;
            }
            return words;
        }

        private static int Nibble(char c)
        {
            return c <= '9' ? c - '0' : c - 'a' + 10;
        }
    }
}
