#pragma once
// Cryptographically secure randomness for the Silkroad security handshake.
//
// The handshake derives its Blowfish and Diffie-Hellman key material from random values, so
// they must come from the operating system's CSPRNG: BCryptGenRandom on Windows and
// getrandom() on Linux (with /dev/urandom only when the call is missing). Header-only; on
// MSVC the header links bcrypt.lib by itself.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN   // keep winsock.h(v1) out of windows.h so this never fights winsock2.h
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")   // auto-link
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

namespace silkroad {
namespace net {
namespace security {

// Fill out[0..len) from the OS CSPRNG. Returns true on success. BCRYPT_USE_SYSTEM_PREFERRED_RNG needs no
// algorithm handle and does not block; STATUS_SUCCESS == 0.
inline bool SecureRandomBytes(std::uint8_t* out, std::size_t len) {
    if (len == 0) {
        return true;
    }
    if (out == nullptr || len > 0xffffffffull) {
        return false;
    }
#ifdef _WIN32
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(len),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    // getrandom() first; /dev/urandom only when the call is missing (ENOSYS). Any other failure is final.
    std::size_t done = 0;
    bool use_device = false;
    while (done < len) {
        const ssize_t n = ::getrandom(out + done, len - done, 0);
        if (n > 0) {
            done += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && errno == ENOSYS) {
            use_device = true;
            break;
        } else {
            return false;
        }
    }
    if (!use_device) {
        return true;
    }
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    bool ok = true;
    while (done < len) {
        const ssize_t n = ::read(fd, out + done, len - done);
        if (n > 0) {
            done += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    ::close(fd);
    return ok;
#endif
}

// Fail-closed: a process that cannot obtain OS entropy must not go on with a predictable
// session key. The system RNG does not fail on a healthy host; the abort is the backstop.
inline void SecureRandomOrDie(std::uint8_t* out, std::size_t len) {
    if (!SecureRandomBytes(out, len)) {
        std::fprintf(stderr,
                     "FATAL: OS CSPRNG failed -- aborting rather than "
                     "deriving a predictable session key\n");
        std::abort();
    }
}

// A CSPRNG uint32, assembled little-endian from 4 secure bytes.
inline std::uint32_t SecureRandomU32() {
    std::uint8_t b[4];
    SecureRandomOrDie(b, sizeof(b));
    return static_cast<std::uint32_t>(b[0]) |
           (static_cast<std::uint32_t>(b[1]) << 8) |
           (static_cast<std::uint32_t>(b[2]) << 16) |
           (static_cast<std::uint32_t>(b[3]) << 24);
}

// A CSPRNG byte in [1,255] (never 0) -- the range the count, crc and
// handshake seed bytes require. Rejecting 0 keeps the value uniform.
inline std::uint8_t SecureRandomNonZeroByte() {
    std::uint8_t b = 0;
    do {
        SecureRandomOrDie(&b, 1);
    } while (b == 0);
    return b;
}

}  // namespace security
} // namespace net
} // namespace silkroad
