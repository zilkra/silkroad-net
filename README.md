# silkroad-net

[![CI](https://github.com/zilkra/silkroad-net/actions/workflows/ci.yml/badge.svg)](https://github.com/zilkra/silkroad-net/actions/workflows/ci.yml)

The wire layer of Silkroad Online servers and clients: packet framing, the 0x5000 handshake,
Blowfish, MD5 and a TCP connector. The same behaviour is kept in every language of this repo.

| Folder     | What it holds                                                    | State        |
|------------|------------------------------------------------------------------|--------------|
| `cpp/`     | C++17 static library `silkroad_net` and its tests                | available    |
| `dotnet/`  | C# library (netstandard2.1 and net8.0) with the same behaviour   | available    |
| `vectors/` | Language-neutral test cases that every implementation must pass  | available    |

## What the library does

- Frames: build and parse plain, stamped (count and crc bytes), encrypted, stamped secure and relayed frames. A body over 32767 bytes is refused (the builder returns no frame).
- Massive messages: split a large inner packet into 0x600D frames and put them back together.
- Handshake: both sides of the 0x5000 key exchange, with an injectable random source for tests.
- Blowfish ECB in the Silkroad byte order, and MD5.
- A blocking TCP connector (Winsock on Windows, POSIX sockets on Linux).
- A logging hook: the library never logs by itself. A host program sets a sink with `SetNetLogSink`.

The public namespace is `silkroad::net` in C++ and `Silkroad.Net` in C#. Headers are under
`cpp/include/silkroad/net/`, the C# sources under `dotnet/src/Silkroad.Net/`.

## Use it from CMake

As a git submodule:

```
git submodule add <url-of-this-repo> extern/silkroad-net
```

```cmake
add_subdirectory(extern/silkroad-net/cpp)
target_link_libraries(my_program PRIVATE silkroad::net)
```

```cpp
#include "silkroad/net/packet.h"

silkroad::net::Packet p;
p.opcode = 0x2001;
p.body = {0x01, 0x02};
std::vector<uint8_t> frame = p.Frame(nullptr, false);
```

The tests are not built when the library is added with `add_subdirectory`. Set
`SILKROAD_NET_BUILD_TESTS=ON` to build them.

## Use it from C#

`dotnet/src/Silkroad.Net` targets `netstandard2.1` and `net8.0` and needs nothing beyond the BCL.
Add the project (or a git submodule of this repo) to your solution:

```
dotnet add reference extern/silkroad-net/dotnet/src/Silkroad.Net/Silkroad.Net.csproj
```

```csharp
using Silkroad.Net;

var p = new Packet { Opcode = 0x2001, Body = new byte[] { 0x01, 0x02 } };
byte[] frame = p.Frame();
```

The class names follow the C++ ones (`Packet`, `Multipart`, `SroSecurity`, `Blowfish`, `Connector`).
C++ free functions became static members: `Massive.Build` (`BuildMassive`), `Md5.Hex` (`Md5Hex`) and
`NetLog.SetSink` (`SetNetLogSink`).

## Build and test

Requires CMake 3.16 or newer and a C++17 compiler (Visual Studio 2019 or newer, GCC or Clang).

Windows, 32-bit or 64-bit:

```
cmake -S cpp -B build -A Win32
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Use `-A x64` for a 64-bit build.

C# (the .NET 8 SDK; the same command on Windows and Linux):

```
dotnet test dotnet/Silkroad.Net.sln -c Release
dotnet test dotnet/tests/Silkroad.Net.Tests -c Release -p:LibTfm=netstandard2.1
```

The second command runs the same tests against the `netstandard2.1` build of the library.

Linux:

```
cmake -S cpp -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Test vectors

`vectors/` holds plain text files with known answers for Blowfish, MD5, the handshake and framing.
The format is described in [vectors/README.md](vectors/README.md). Every language implementation
must read these files and pass every case. A change to a vector file changes the protocol
behaviour for all languages, so it needs a reason in its commit message.

## License

MIT, see [LICENSE](LICENSE).
