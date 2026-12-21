#include "nextdumper/common/Sha256.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

namespace nextdumper::common
{
    namespace
    {
        constexpr std::array<uint32_t, 64> kRoundConstants = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u,
            0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu,
            0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu,
            0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
            0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
            0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u,
            0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u,
            0xc67178f2u};

        constexpr uint32_t RotateRight(uint32_t value, unsigned int count)
        {
            return (value >> count) | (value << (32u - count));
        }

        void Transform(std::array<uint32_t, 8> &state, const uint8_t *block)
        {
            std::array<uint32_t, 64> words{};
            for (size_t index = 0; index < 16; ++index)
            {
                const size_t offset = index * 4;
                words[index] = (static_cast<uint32_t>(block[offset]) << 24) |
                               (static_cast<uint32_t>(block[offset + 1]) << 16) |
                               (static_cast<uint32_t>(block[offset + 2]) << 8) |
                               static_cast<uint32_t>(block[offset + 3]);
            }
            for (size_t index = 16; index < words.size(); ++index)
            {
                const uint32_t first = RotateRight(words[index - 15], 7) ^ RotateRight(words[index - 15], 18) ^
                                       (words[index - 15] >> 3);
                const uint32_t second = RotateRight(words[index - 2], 17) ^ RotateRight(words[index - 2], 19) ^
                                        (words[index - 2] >> 10);
                words[index] = words[index - 16] + first + words[index - 7] + second;
            }

            uint32_t a = state[0];
            uint32_t b = state[1];
            uint32_t c = state[2];
            uint32_t d = state[3];
            uint32_t e = state[4];
            uint32_t f = state[5];
            uint32_t g = state[6];
            uint32_t h = state[7];
            for (size_t index = 0; index < words.size(); ++index)
            {
                const uint32_t sigma = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
                const uint32_t choice = (e & f) ^ (~e & g);
                const uint32_t first = h + sigma + choice + kRoundConstants[index] + words[index];
                const uint32_t gamma = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
                const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
                const uint32_t second = gamma + majority;
                h = g;
                g = f;
                f = e;
                e = d + first;
                d = c;
                c = b;
                b = a;
                a = first + second;
            }
            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
            state[4] += e;
            state[5] += f;
            state[6] += g;
            state[7] += h;
        }
    } // namespace

    std::string Sha256Hex(std::string_view input)
    {
        if (input.size() > std::numeric_limits<size_t>::max() - 72)
            throw std::length_error("SHA-256 input is too large");
        size_t paddedSize = input.size() + 9;
        paddedSize += (64 - paddedSize % 64) % 64;
        std::vector<uint8_t> padded(paddedSize, 0);
        std::memcpy(padded.data(), input.data(), input.size());
        padded[input.size()] = 0x80;
        const uint64_t bitLength = static_cast<uint64_t>(input.size()) * 8;
        for (size_t index = 0; index < sizeof(bitLength); ++index)
            padded[padded.size() - 1 - index] = static_cast<uint8_t>(bitLength >> (index * 8));

        std::array<uint32_t, 8> state = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                         0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        for (size_t offset = 0; offset < padded.size(); offset += 64)
            Transform(state, padded.data() + offset);

        static constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (const uint32_t word : state)
            for (int shift = 24; shift >= 0; shift -= 8)
            {
                const uint8_t byte = static_cast<uint8_t>(word >> shift);
                result += digits[byte >> 4];
                result += digits[byte & 0x0f];
            }
        return result;
    }
} // namespace nextdumper::common
