using System;
using System.Net;
using System.Net.Sockets;

namespace Silkroad.Net
{
    /// <summary>
    /// Blocking IPv4 TCP connector. Every failure of <see cref="SendAll"/> and <see cref="RecvAll"/> is reported as
    /// false; the LastRecv properties keep the detail of the most recent receive failure.
    /// </summary>
    public sealed class Connector : IByteTransport
    {
        private Socket? _socket;

        /// <summary>recv result of the last <see cref="RecvAll"/>: 1 = it worked, 0 = orderly shutdown by the peer, -1 = error.</summary>
        public int LastRecvResult { get; private set; } = 1;

        /// <summary>The socket error code at the last failure; 0 when the peer closed in order.</summary>
        public int LastRecvError { get; private set; }

        /// <summary>Bytes already received before the failing call.</summary>
        public int LastRecvGot { get; private set; }

        /// <summary>The managed thread that ran the last failing receive.</summary>
        public int LastRecvThread { get; private set; }

        public bool IsConnected => _socket != null;

        /// <summary>Resolves the host (IPv4) and connects to the first address that answers. False when none does.</summary>
        public bool Connect(string host, ushort port)
        {
            if (host == null)
            {
                throw new ArgumentNullException(nameof(host));
            }
            Close();

            IPAddress[] addresses;
            try
            {
                addresses = Dns.GetHostAddresses(host);
            }
            catch (SocketException)
            {
                return false;
            }
            catch (ArgumentException)
            {
                return false;
            }

            foreach (IPAddress address in addresses)
            {
                if (address.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }
                Socket socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    socket.Connect(new IPEndPoint(address, port));
                    _socket = socket;
                    return true;
                }
                catch (SocketException)
                {
                    socket.Dispose();
                }
            }
            return false;
        }

        public bool SendAll(ReadOnlySpan<byte> data)
        {
            Socket? socket = _socket;
            if (socket == null)
            {
                return false;
            }
            try
            {
                int sent = 0;
                while (sent < data.Length)
                {
                    int result = socket.Send(data.Slice(sent), SocketFlags.None);
                    if (result <= 0)
                    {
                        return false;
                    }
                    sent += result;
                }
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        public bool RecvAll(Span<byte> data)
        {
            Socket? socket = _socket;
            int received = 0;
            int result = 0;
            int error = 0;
            if (socket == null)
            {
                result = -1;
                error = (int)SocketError.NotConnected;
            }
            else
            {
                try
                {
                    while (received < data.Length)
                    {
                        result = socket.Receive(data.Slice(received), SocketFlags.None);
                        if (result <= 0)
                        {
                            break;
                        }
                        received += result;
                    }
                }
                catch (SocketException e)
                {
                    result = -1;
                    error = (int)e.SocketErrorCode;
                }
                catch (ObjectDisposedException)
                {
                    result = -1;
                    error = (int)SocketError.Shutdown;
                }
            }

            if (socket != null && received == data.Length && (result > 0 || data.Length == 0))
            {
                LastRecvResult = 1;
                LastRecvError = 0;
                LastRecvGot = received;
                return true;
            }
            LastRecvResult = result < 0 ? -1 : 0;
            LastRecvError = result < 0 ? error : 0;
            LastRecvGot = received;
            LastRecvThread = Environment.CurrentManagedThreadId;
            return false;
        }

        public bool WaitReadable(int timeoutMs)
        {
            Socket? socket = _socket;
            if (socket == null)
            {
                return true;   // closed: let the caller's RecvAll fail now
            }
            try
            {
                int micro = timeoutMs < 0 ? -1 : (int)Math.Min((long)timeoutMs * 1000, int.MaxValue);
                return socket.Poll(micro, SelectMode.SelectRead);
            }
            catch (SocketException)
            {
                return true;   // broken: ends the wait
            }
            catch (ObjectDisposedException)
            {
                return true;
            }
        }

        public void Close()
        {
            Socket? socket = _socket;
            _socket = null;
            if (socket == null)
            {
                return;
            }
            NetLog.Write(NetLogLevel.Info, "connector CLOSE by thread=" + Environment.CurrentManagedThreadId);
            try
            {
                socket.Close();
            }
            catch (SocketException)
            {
            }
        }

        public void Dispose()
        {
            Close();
        }
    }
}
