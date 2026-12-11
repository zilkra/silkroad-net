using System;
using System.Threading;

namespace Silkroad.Net
{
    public enum NetLogLevel
    {
        Debug,
        Info,
        Warn,
        Error
    }

    /// <summary>Receives one finished message (no newline, no timestamp).</summary>
    public delegate void NetLogSink(NetLogLevel level, string message);

    /// <summary>
    /// Logging hook. The library never logs by itself: it reports through <see cref="Write"/> and the host
    /// program decides where the text goes. With no sink installed nothing happens.
    /// </summary>
    public static class NetLog
    {
        /// <summary>Longest message handed to a sink; longer text is cut.</summary>
        public const int MaxMessageLength = 511;

        private static NetLogSink? s_sink;

        /// <summary>Installs the sink; pass null to remove it.</summary>
        public static void SetSink(NetLogSink? sink)
        {
            Volatile.Write(ref s_sink, sink);
        }

        public static NetLogSink? GetSink()
        {
            return Volatile.Read(ref s_sink);
        }

        public static void Write(NetLogLevel level, string message)
        {
            NetLogSink? sink = Volatile.Read(ref s_sink);
            if (sink == null || message == null)
            {
                return;
            }
            if (message.Length > MaxMessageLength)
            {
                message = message.Substring(0, MaxMessageLength);
            }
            sink(level, message);
        }
    }
}
