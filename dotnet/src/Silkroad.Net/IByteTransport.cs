using System;

namespace Silkroad.Net
{
    /// <summary>
    /// The byte pipe a session talks over. <see cref="Connector"/> is the TCP implementation; tests can
    /// supply an in-memory one.
    /// </summary>
    public interface IByteTransport : IDisposable
    {
        /// <summary>Sends every byte, blocking. False = the pipe is gone.</summary>
        bool SendAll(ReadOnlySpan<byte> data);

        /// <summary>Fills the buffer, blocking. False = the pipe is gone.</summary>
        bool RecvAll(Span<byte> data);

        /// <summary>
        /// True when at least one byte can be read without blocking, waiting at most <paramref name="timeoutMs"/>.
        /// A closed pipe also reports true so the following <see cref="RecvAll"/> fails promptly.
        /// </summary>
        bool WaitReadable(int timeoutMs);

        void Close();
    }
}
