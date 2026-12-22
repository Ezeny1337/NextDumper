#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

namespace nextdumper::decoding
{
    enum class NameTextFamily : std::uint8_t
    {
        Identity,
        ByteXor,
        LengthSchedule,
    };

    [[nodiscard]] inline const char *NameTextFamilyName(NameTextFamily family)
    {
        switch (family)
        {
        case NameTextFamily::Identity:
            return "identity";
        case NameTextFamily::ByteXor:
            return "byte-xor";
        case NameTextFamily::LengthSchedule:
            return "length-schedule";
        }
        return "unknown";
    }

    struct NameTextCodec
    {
        NameTextFamily Family = NameTextFamily::Identity;
        std::uint8_t Key = 0;

        [[nodiscard]] constexpr bool IsValid() const
        {
            switch (Family)
            {
            case NameTextFamily::Identity:
            case NameTextFamily::LengthSchedule:
                return Key == 0;
            case NameTextFamily::ByteXor:
                return true;
            }
            return false;
        }

        [[nodiscard]] constexpr bool RequiresLength() const { return Family == NameTextFamily::LengthSchedule; }

        [[nodiscard]] bool Apply(std::uint8_t *bytes, std::size_t byteCount, std::size_t length, bool wide) const
        {
            const std::size_t width = wide ? 2 : 1;
            if (!IsValid() || !bytes || length == 0 || length > 1024 || length > byteCount / width ||
                length * width != byteCount)
                return false;

            if (Family == NameTextFamily::Identity)
                return true;
            if (Family == NameTextFamily::ByteXor)
            {
                for (std::size_t index = 0; index < byteCount; ++index)
                    bytes[index] ^= Key;
                return true;
            }

            const std::uint32_t key = LengthKey(static_cast<std::uint32_t>(length));
            if (!wide)
            {
                for (std::size_t index = 0; index < byteCount; ++index)
                    bytes[index] = static_cast<std::uint8_t>(~bytes[index]) ^ static_cast<std::uint8_t>(key & 0x80u);
                return true;
            }

            // NamePool 以目标小端序存储 UTF-16 代码单元
            const std::uint16_t wideKey = static_cast<std::uint16_t>((key | 0x7Fu) + 0x80u);
            for (std::size_t index = 0; index < byteCount; index += 2)
            {
                bytes[index] ^= static_cast<std::uint8_t>(wideKey);
                bytes[index + 1] ^= static_cast<std::uint8_t>(wideKey >> 8);
            }
            return true;
        }

    private:
        [[nodiscard]] static std::uint32_t LengthKey(std::uint32_t length)
        {
            switch (length % 9u)
            {
            case 0u:
                return (length & 0x1Fu) + length;
            case 1u:
                return (length ^ 0xDFu) + length;
            case 2u:
                return (length | 0xCFu) + length;
            case 3u:
                return 33u * length;
            case 4u:
                return length + (length >> 2);
            case 5u:
                return 3u * length + 5u;
            case 6u:
                return ((4u * length) | 5u) + length;
            case 7u:
                return ((length >> 4) | 7u) + length;
            default:
                return (length ^ 0xCu) + length;
            }
        }
    };

    [[nodiscard]] inline bool DecodeUtf16LeToUtf8(const std::uint8_t *bytes, std::size_t byteCount,
                                                  std::string &output)
    {
        if ((byteCount != 0 && bytes == nullptr) || byteCount % sizeof(std::uint16_t) != 0)
            return false;

        std::string decoded;
        decoded.reserve(byteCount);
        const auto append = [&decoded](std::uint32_t codePoint)
        {
            if (codePoint <= 0x7Fu)
                decoded.push_back(static_cast<char>(codePoint));
            else if (codePoint <= 0x7FFu)
            {
                decoded.push_back(static_cast<char>(0xC0u | (codePoint >> 6)));
                decoded.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
            }
            else if (codePoint <= 0xFFFFu)
            {
                decoded.push_back(static_cast<char>(0xE0u | (codePoint >> 12)));
                decoded.push_back(static_cast<char>(0x80u | ((codePoint >> 6) & 0x3Fu)));
                decoded.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
            }
            else
            {
                decoded.push_back(static_cast<char>(0xF0u | (codePoint >> 18)));
                decoded.push_back(static_cast<char>(0x80u | ((codePoint >> 12) & 0x3Fu)));
                decoded.push_back(static_cast<char>(0x80u | ((codePoint >> 6) & 0x3Fu)));
                decoded.push_back(static_cast<char>(0x80u | (codePoint & 0x3Fu)));
            }
        };

        for (std::size_t offset = 0; offset < byteCount; offset += sizeof(std::uint16_t))
        {
            std::uint32_t codePoint = static_cast<std::uint32_t>(bytes[offset]) |
                                      (static_cast<std::uint32_t>(bytes[offset + 1]) << 8);
            if (codePoint == 0)
                return false;
            if (codePoint >= 0xD800u && codePoint <= 0xDBFFu)
            {
                if (offset + 2 >= byteCount)
                    return false;
                const std::uint32_t low = static_cast<std::uint32_t>(bytes[offset + 2]) |
                                          (static_cast<std::uint32_t>(bytes[offset + 3]) << 8);
                if (low < 0xDC00u || low > 0xDFFFu)
                    return false;
                codePoint = 0x10000u + ((codePoint - 0xD800u) << 10) + (low - 0xDC00u);
                offset += 2;
            }
            else if (codePoint >= 0xDC00u && codePoint <= 0xDFFFu)
                return false;
            append(codePoint);
        }
        output = std::move(decoded);
        return true;
    }

    [[nodiscard]] inline bool IsPrintableUtf8(std::string_view text)
    {
        if (text.empty())
            return false;
        for (std::size_t offset = 0; offset < text.size();)
        {
            const auto first = static_cast<std::uint8_t>(text[offset]);
            std::uint32_t codePoint = 0;
            std::size_t width = 0;
            std::uint32_t minimum = 0;
            if (first <= 0x7Fu)
            {
                codePoint = first;
                width = 1;
            }
            else if ((first & 0xE0u) == 0xC0u)
            {
                codePoint = first & 0x1Fu;
                width = 2;
                minimum = 0x80u;
            }
            else if ((first & 0xF0u) == 0xE0u)
            {
                codePoint = first & 0x0Fu;
                width = 3;
                minimum = 0x800u;
            }
            else if ((first & 0xF8u) == 0xF0u)
            {
                codePoint = first & 0x07u;
                width = 4;
                minimum = 0x10000u;
            }
            else
                return false;
            if (width > text.size() - offset)
                return false;
            for (std::size_t index = 1; index < width; ++index)
            {
                const auto next = static_cast<std::uint8_t>(text[offset + index]);
                if ((next & 0xC0u) != 0x80u)
                    return false;
                codePoint = (codePoint << 6) | (next & 0x3Fu);
            }
            if (codePoint < minimum || codePoint > 0x10FFFFu ||
                (codePoint >= 0xD800u && codePoint <= 0xDFFFu) || codePoint < 0x20u ||
                (codePoint >= 0x7Fu && codePoint <= 0x9Fu))
                return false;
            offset += width;
        }
        return true;
    }
} // namespace nextdumper::decoding
