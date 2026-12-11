using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace Silkroad.Net.Tests
{
    [Collection("NetLog")]
    public class ConnectorTests
    {
        private static TcpListener Listen()
        {
            TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(1);
            return listener;
        }

        private static ushort PortOf(TcpListener listener) => (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

        [Fact]
        public void ConnectSendReceiveAndWait()
        {
            TcpListener listener = Listen();
            try
            {
                using (Connector c = new Connector())
                {
                    Assert.True(c.Connect("127.0.0.1", PortOf(listener)));
                    using (TcpClient peer = listener.AcceptTcpClient())
                    {
                        NetworkStream stream = peer.GetStream();

                        Assert.True(c.SendAll(new byte[] { 1, 2, 3, 4, 5 }));
                        byte[] got = new byte[5];
                        Assert.Equal(5, ReadExactly(stream, got));
                        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, got);

                        Assert.False(c.WaitReadable(50));       // nothing sent yet
                        stream.Write(new byte[] { 9, 8, 7 }, 0, 3);
                        Assert.True(c.WaitReadable(2000));
                        byte[] back = new byte[3];
                        Assert.True(c.RecvAll(back));
                        Assert.Equal(new byte[] { 9, 8, 7 }, back);
                        Assert.Equal(1, c.LastRecvResult);
                        Assert.Equal(3, c.LastRecvGot);
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        [Fact]
        public void PeerClosingMidReadIsAnOrderlyShutdownWithTheBytesSoFar()
        {
            TcpListener listener = Listen();
            try
            {
                using (Connector c = new Connector())
                {
                    Assert.True(c.Connect("127.0.0.1", PortOf(listener)));
                    using (TcpClient peer = listener.AcceptTcpClient())
                    {
                        peer.GetStream().Write(new byte[] { 1, 2 }, 0, 2);
                    }   // peer closed after two bytes
                    Assert.False(c.RecvAll(new byte[4]));
                    Assert.Equal(0, c.LastRecvResult);
                    Assert.Equal(0, c.LastRecvError);
                    Assert.Equal(2, c.LastRecvGot);
                    Assert.True(c.WaitReadable(1000));          // a closed pipe reads as readable
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        [Fact]
        public void ConnectFailsWhenNobodyListensAndForABadHost()
        {
            TcpListener listener = Listen();
            ushort port = PortOf(listener);
            listener.Stop();
            using (Connector c = new Connector())
            {
                Assert.False(c.Connect("127.0.0.1", port));
                Assert.False(c.IsConnected);
                Assert.False(c.Connect("no-such-host.invalid", 1));
            }
        }

        [Fact]
        public void UnconnectedAndClosedConnectorsFailQuickly()
        {
            using (Connector c = new Connector())
            {
                Assert.False(c.SendAll(new byte[1]));
                Assert.False(c.RecvAll(new byte[1]));
                Assert.Equal(-1, c.LastRecvResult);
                Assert.True(c.WaitReadable(10));
                c.Close();      // closing twice is fine
            }
        }

        [Fact]
        public void CloseIsLoggedAndTheSocketIsGone()
        {
            TcpListener listener = Listen();
            List<string> log = new List<string>();
            NetLog.SetSink((level, message) => log.Add(message));
            try
            {
                Connector c = new Connector();
                Assert.True(c.Connect("127.0.0.1", PortOf(listener)));
                c.Close();
                c.Close();
                Assert.Single(log);
                Assert.StartsWith("connector CLOSE", log[0]);
                Assert.False(c.IsConnected);
                Assert.False(c.SendAll(new byte[1]));
            }
            finally
            {
                NetLog.SetSink(null);
                listener.Stop();
            }
        }

        private static int ReadExactly(NetworkStream stream, byte[] buffer)
        {
            int total = 0;
            while (total < buffer.Length)
            {
                int n = stream.Read(buffer, total, buffer.Length - total);
                if (n <= 0) break;
                total += n;
            }
            return total;
        }
    }
}
