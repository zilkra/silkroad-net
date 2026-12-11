using System;

namespace Silkroad.Net
{
    /// <summary>
    /// Reassembles the "massive" message used for anything bigger than one frame: a 0x600D announce
    /// [01][chunk_count u16][inner opcode u16] followed by chunk_count 0x600D data frames [00][bytes...].
    /// Ordinary frames may arrive between the parts; the owner dispatches those itself and only feeds 0x600D
    /// frames here.
    /// </summary>
    public sealed class Multipart
    {
        public const ushort Opcode = 0x600d;
        public const int MaxChunks = 4096;
        public const int MaxBytes = 16 * 1024 * 1024;

        private bool _announced;
        private ushort _inner;
        private int _expected;
        private int _received;
        private byte[] _data = new byte[0];
        private int _length;

        /// <summary>
        /// Half-built messages thrown away (a new announce mid-message, a malformed announce or an over-cap message
        /// while one was in progress). Frames <see cref="Feed"/> refused are not counted here.
        /// </summary>
        public int Discarded { get; private set; }

        /// <summary>True once every announced chunk arrived (immediately for an announce of 0 chunks).</summary>
        public bool Complete => _announced && _received == _expected;

        /// <summary>
        /// True = the frame was a well formed announce or data part for the current message. False = not a 0x600D
        /// frame, a malformed part, or data with no announce (state unchanged, except that a malformed announce
        /// discards a half-built message).
        /// </summary>
        public bool Feed(Packet part)
        {
            if (part == null)
            {
                throw new ArgumentNullException(nameof(part));
            }
            byte[] body = part.Body;
            if (part.Opcode != Opcode || body.Length == 0)
            {
                return false;
            }

            if (body[0] == 0x01)
            {
                Abandon();
                if (body.Length != 5)
                {
                    return false;
                }
                int count = body[1] | (body[2] << 8);
                if (count > MaxChunks)
                {
                    return false;
                }
                _expected = count;
                _inner = (ushort)(body[3] | (body[4] << 8));
                _announced = true;
                return true;
            }

            if (body[0] != 0x00 || !_announced || _received >= _expected)
            {
                return false;
            }
            int add = body.Length - 1;
            if ((long)_length + add > MaxBytes)
            {
                Abandon();
                return false;
            }
            if (_length + add > _data.Length)
            {
                Array.Resize(ref _data, Math.Max(_length + add, Math.Min(_data.Length * 2, MaxBytes)));
            }
            Array.Copy(body, 1, _data, _length, add);
            _length += add;
            _received++;
            return true;
        }

        /// <summary>The reassembled inner packet; resets for the next message. An empty packet if not <see cref="Complete"/>.</summary>
        public Packet Take()
        {
            Packet result = new Packet();
            if (!Complete)
            {
                return result;
            }
            result.Opcode = _inner;
            result.Body = new byte[_length];
            Array.Copy(_data, 0, result.Body, 0, _length);
            Reset();
            return result;
        }

        private void Reset()
        {
            _announced = false;
            _inner = 0;
            _expected = 0;
            _received = 0;
            _length = 0;
            _data = new byte[0];
        }

        private void Abandon()
        {
            if (_announced && _received < _expected)
            {
                Discarded++;
            }
            Reset();
        }
    }
}
