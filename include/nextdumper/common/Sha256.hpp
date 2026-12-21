#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace nextdumper::common
{
    [[nodiscard]] std::string Sha256Hex(std::string_view input);

    [[nodiscard]] inline std::string Sha256Prefix(std::string_view fullHash, size_t length = 7)
    {
        return std::string(fullHash.substr(0, length));
    }
} // namespace nextdumper::common
