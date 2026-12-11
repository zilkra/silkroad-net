#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace silkroad {
namespace net {

// Returns the lowercase 32-char hex MD5 of the input bytes. Silkroad login servers compare
// the MD5 of the account password.
std::string Md5Hex(const uint8_t* data, size_t len);
std::string Md5Hex(const std::string& text);

} // namespace net
} // namespace silkroad
