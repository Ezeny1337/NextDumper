#include "nextdumper/analysis/FunctionIndex.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iterator>
#include <limits>
#include <utility>
#include <vector>

namespace nextdumper::analysis
{
    namespace
    {
        constexpr uint32_t kPtLoad = 1;
        constexpr uint32_t kPtGnuEhFrame = 0x6474e550;
        constexpr uint8_t kVersion = 1;
        constexpr uint8_t kFdeCountUdata4 = 0x03;
        constexpr uint8_t kTableSdata4Datarel = 0x3B;
        constexpr uint8_t kEhFramePtrSdata4Datarel = 0x1B;
        constexpr size_t kHeaderBytes = 12;
        constexpr size_t kEntryBytes = 8;
        constexpr size_t kMaxProgramHeaders = 1024;
        constexpr uint64_t kMaxProgramHeaderOffset = 1024 * 1024;
        constexpr uint32_t kMaxCieBytes = 256;
        constexpr uint32_t kMaxFdeBytes = 4096;
        constexpr size_t kMaxEhFrameEntries = 4 * 1024 * 1024;

        bool AddSigned(uint64_t base, int64_t delta, uint64_t &value)
        {
            if (delta < 0)
            {
                const uint64_t magnitude = static_cast<uint64_t>(-(delta + 1)) + 1;
                if (base < magnitude)
                    return false;
                value = base - magnitude;
            }
            else
            {
                const uint64_t positive = static_cast<uint64_t>(delta);
                if (base > UINT64_MAX - positive)
                    return false;
                value = base + positive;
            }
            return true;
        }

        bool ContainsBytes(uint64_t address, uint64_t size, uint64_t base, uint64_t end)
        {
            return size != 0 && address >= base && address < end && size <= end - address &&
                   address <= UINTPTR_MAX && size - 1 <= UINTPTR_MAX - address;
        }

        void AppendSource(std::string &source, const std::string &addition)
        {
            if (addition.empty())
                return;
            for (size_t found = source.find(addition); found != std::string::npos;
                 found = source.find(addition, found + 1))
                if ((found == 0 || source[found - 1] == '+') &&
                    (found + addition.size() == source.size() || source[found + addition.size()] == '+'))
                    return;
            if (!source.empty())
                source += '+';
            source += addition;
        }

        uint16_t ReadU16(const uint8_t *data)
        {
            uint16_t value = 0;
            std::memcpy(&value, data, sizeof(value));
            return value;
        }

        uint32_t ReadU32(const uint8_t *data)
        {
            uint32_t value = 0;
            std::memcpy(&value, data, sizeof(value));
            return value;
        }

        uint64_t ReadU64(const uint8_t *data)
        {
            uint64_t value = 0;
            std::memcpy(&value, data, sizeof(value));
            return value;
        }

        struct ProgramView
        {
            uint32_t Type = 0;
            uint64_t Offset = 0;
            uint64_t Vaddr = 0;
            uint64_t Filesz = 0;
            uint64_t Memsz = 0;
        };

        ProgramView ReadProgram(const uint8_t *data, bool elf64)
        {
            ProgramView program;
            program.Type = ReadU32(data);
            if (elf64)
            {
                program.Offset = ReadU64(data + 8);
                program.Vaddr = ReadU64(data + 16);
                program.Filesz = ReadU64(data + 32);
                program.Memsz = ReadU64(data + 40);
            }
            else
            {
                program.Offset = ReadU32(data + 4);
                program.Vaddr = ReadU32(data + 8);
                program.Filesz = ReadU32(data + 16);
                program.Memsz = ReadU32(data + 20);
            }
            return program;
        }

        uint64_t BackedBytes(uint64_t filesz, uint64_t memsz)
        {
            if (filesz == 0)
                return memsz;
            return memsz == 0 ? filesz : std::min(filesz, memsz);
        }

        bool FieldSize(uint8_t encoding, bool elf64, size_t &size, bool &signedValue, bool &pcrel)
        {
            const uint8_t format = encoding & 0x0F;
            const uint8_t application = encoding & 0x70;
            if ((encoding & 0x80) != 0 || (application != 0x00 && application != 0x10))
                return false;

            pcrel = application == 0x10;
            signedValue = false;
            switch (format)
            {
            case 0x00:
                size = elf64 ? 8 : 4;
                return true;
            case 0x02:
                size = 2;
                return true;
            case 0x03:
                size = 4;
                return true;
            case 0x04:
                size = 8;
                return true;
            case 0x0A:
                size = 2;
                signedValue = true;
                return true;
            case 0x0B:
                size = 4;
                signedValue = true;
                return true;
            case 0x0C:
                size = 8;
                signedValue = true;
                return true;
            default:
                return false;
            }
        }

        bool ReadUnsigned(const MemoryView &memory, uintptr_t address, size_t size, uint64_t &value)
        {
            if (size != 1 && size != 2 && size != 4 && size != 8)
                return false;
            std::array<uint8_t, 8> bytes{};
            const auto read = memory.ReadBytes(address, bytes.data(), size);
            if (!read.Ok())
                return false;

            value = 0;
            for (size_t index = 0; index < size; ++index)
                value |= uint64_t{bytes[index]} << (index * 8);
            return true;
        }

        bool ReadSigned(const MemoryView &memory, uintptr_t address, size_t size, int64_t &value)
        {
            uint64_t raw = 0;
            if (!ReadUnsigned(memory, address, size, raw))
                return false;
            const unsigned bits = static_cast<unsigned>(size * 8);
            if (bits == 64)
            {
                std::memcpy(&value, &raw, sizeof(value));
                return true;
            }
            const uint64_t sign = uint64_t{1} << (bits - 1);
            value = (raw & sign) ? -static_cast<int64_t>((uint64_t{1} << bits) - raw) : static_cast<int64_t>(raw);
            return true;
        }

        bool ReadUleb(const uint8_t *data, size_t size, size_t &offset, uint64_t &value)
        {
            value = 0;
            unsigned shift = 0;
            while (offset < size && shift < 64)
            {
                const uint8_t byte = data[offset++];
                if (shift == 63 && (byte & 0x7E) != 0)
                    return false;
                value |= static_cast<uint64_t>(byte & 0x7F) << shift;
                if ((byte & 0x80) == 0)
                    return true;
                shift += 7;
            }
            return false;
        }

        bool ReadSleb(const uint8_t *data, size_t size, size_t &offset, int64_t &value)
        {
            uint64_t raw = 0;
            unsigned shift = 0;
            uint8_t byte = 0;
            while (offset < size && shift < 64)
            {
                byte = data[offset++];
                if (shift == 63 && (byte & 0x7F) != 0 && (byte & 0x7F) != 0x7F)
                    return false;
                raw |= static_cast<uint64_t>(byte & 0x7F) << shift;
                shift += 7;
                if ((byte & 0x80) == 0)
                {
                    if (shift < 64 && (byte & 0x40) != 0)
                        raw |= ~uint64_t{0} << shift;
                    value = static_cast<int64_t>(raw);
                    return true;
                }
            }
            return false;
        }

        bool ParseCie(const MemoryView &memory, uint64_t cie, bool elf64, uint64_t moduleEnd,
                      uint8_t &fdeEncoding)
        {
            if (!ContainsBytes(cie, 4, 0, moduleEnd))
                return false;

            uint32_t length = 0;
            const auto lengthRead = memory.ReadBytes(static_cast<uintptr_t>(cie), &length, sizeof(length));
            if (!lengthRead.Ok() || length < 4 || length > kMaxCieBytes ||
                !ContainsBytes(cie, uint64_t{length} + 4, 0, moduleEnd))
                return false;

            std::array<uint8_t, kMaxCieBytes> body{};
            const auto bodyRead = memory.ReadBytes(static_cast<uintptr_t>(cie + 4), body.data(), length);
            if (!bodyRead.Ok())
                return false;

            if (ReadU32(body.data()) != 0)
                return false;

            size_t offset = 4;
            if (offset >= length)
                return false;
            const uint8_t version = body[offset++];
            if (version != 1)
                return false;

            char augmentation[16]{};
            size_t augmentationSize = 0;
            while (offset < length && body[offset] != 0)
            {
                if (augmentationSize + 1 >= sizeof(augmentation))
                    return false;
                augmentation[augmentationSize++] = static_cast<char>(body[offset++]);
            }
            if (offset >= length)
                return false;
            ++offset;

            uint64_t codeAlignment = 0;
            int64_t dataAlignment = 0;
            if (!ReadUleb(body.data(), length, offset, codeAlignment) ||
                !ReadSleb(body.data(), length, offset, dataAlignment))
                return false;
            (void)codeAlignment;
            (void)dataAlignment;
            if (offset >= length)
                return false;
            ++offset; // 返回地址寄存器，version 1 为单字节

            fdeEncoding = 0x00;
            if (augmentationSize == 0)
                return false;
            if (augmentation[0] != 'z')
                return false;

            uint64_t augmentationLength = 0;
            if (!ReadUleb(body.data(), length, offset, augmentationLength) ||
                augmentationLength > length - offset)
                return false;

            if (augmentationSize == 2 && augmentation[1] == 'R')
            {
                if (augmentationLength < 1)
                    return false;
                fdeEncoding = body[offset];
            }
            else if (augmentationSize == 1)
            {
                fdeEncoding = 0x00;
            }
            else
            {
                return false;
            }

            size_t fieldSize = 0;
            bool signedValue = false;
            bool pcrel = false;
            if (!FieldSize(fdeEncoding, elf64, fieldSize, signedValue, pcrel))
                return false;
            (void)fieldSize;
            (void)signedValue;
            (void)pcrel;
            return true;
        }
    } // namespace

    bool FunctionIndex::ReadFdeRange(uint64_t expectedStart, uint64_t fde, FunctionRange &out,
                                     bool &conflicted) const
    {
        conflicted = false;
        if (memory_ == nullptr || !ContainsBytes(fde, 8, moduleBase_, moduleEnd_))
            return false;

        std::array<uint8_t, 8> header{};
        const auto headerRead = memory_->ReadBytes(static_cast<uintptr_t>(fde), header.data(), header.size());
        if (!headerRead.Ok())
            return false;
        const uint32_t length = ReadU32(header.data());
        const uint32_t ciePointer = ReadU32(header.data() + 4);
        if (length < 12 || length > kMaxFdeBytes || ciePointer == 0 ||
            !ContainsBytes(fde, uint64_t{length} + 4, moduleBase_, moduleEnd_))
            return false;

        const uint64_t cieField = fde + 4;
        if (ciePointer > cieField)
            return false;
        const uint64_t cie = cieField - ciePointer;
        if (cie < moduleBase_ || cie >= moduleEnd_)
            return false;

        uint8_t fdeEncoding = 0;
        if (!ParseCie(*memory_, cie, elf64_, moduleEnd_, fdeEncoding))
            return false;

        size_t initialSize = 0;
        bool signedValue = false;
        bool pcrel = false;
        if (!FieldSize(fdeEncoding, elf64_, initialSize, signedValue, pcrel))
            return false;
        if (length < 4 + initialSize + initialSize)
            return false;
        const uint64_t initialField = fde + 8;
        uint64_t initialValue = 0;
        if (signedValue)
        {
            int64_t signedInitial = 0;
            if (!ReadSigned(*memory_, static_cast<uintptr_t>(initialField), initialSize, signedInitial) ||
                !AddSigned(pcrel ? initialField : 0, signedInitial, initialValue))
                return false;
        }
        else
        {
            if (!ReadUnsigned(*memory_, static_cast<uintptr_t>(initialField), initialSize, initialValue))
                return false;
            if (pcrel)
            {
                if (initialValue > UINT64_MAX - initialField)
                    return false;
                initialValue += initialField;
            }
        }
        if (initialValue != expectedStart)
        {
            conflicted = true;
            return false;
        }

        uint64_t range = 0;
        if (signedValue)
        {
            int64_t signedRange = 0;
            if (!ReadSigned(*memory_, static_cast<uintptr_t>(initialField + initialSize), initialSize, signedRange) ||
                signedRange <= 0)
                return false;
            range = static_cast<uint64_t>(signedRange);
        }
        else if (!ReadUnsigned(*memory_, static_cast<uintptr_t>(initialField + initialSize), initialSize, range) ||
                 range == 0)
        {
            return false;
        }

        if (!ContainsBytes(expectedStart, range, moduleBase_, moduleEnd_) ||
            range > std::numeric_limits<size_t>::max())
            return false;
        const uint64_t end = expectedStart + range;
        if (end > ExecutableLimit(expectedStart) ||
            !memory_->IsExecutable(static_cast<uintptr_t>(expectedStart), static_cast<size_t>(range)))
            return false;

        out = {};
        out.Start = expectedStart;
        out.End = end;
        out.Mode = CodeMode::Arm64;
        out.Source = "gnu-eh-frame";
        out.Confidence = CodeEvidenceConfidence::Authoritative;
        out.ExtentPrecise = true;
        return true;
    }

    uint64_t FunctionIndex::ExecutableLimit(uint64_t address) const
    {
        const auto after = std::upper_bound(executable_.begin(), executable_.end(), address,
                                            [](uint64_t value, const auto &range)
                                            { return value < range.first; });
        if (after == executable_.begin())
            return 0;
        const auto &range = *std::prev(after);
        return address < range.second ? range.second : 0;
    }

    bool FunctionIndex::ReadEhFrame(const ImageModel &image, std::string &error)
    {
        error.clear();
        const MemoryView &memory = image.Memory();
        const uintptr_t base = image.Base();
        if (!memory.IsReadable(base, 16))
        {
            error = "elf-header-unreadable";
            return false;
        }

        std::array<uint8_t, 64> header{};
        const auto magicRead = memory.ReadBytes(base, header.data(), 16);
        if (!magicRead.Ok() || std::memcmp(header.data(), "\177ELF", 4) != 0 || header[5] != 1)
        {
            error = "elf-header-invalid";
            return false;
        }

        const bool elf64 = header[4] == 2;
        if (!elf64 && header[4] != 1)
        {
            error = "elf-class-unsupported";
            return false;
        }

        const size_t headerSize = elf64 ? 64 : 52;
        const auto headerRead = memory.ReadBytes(base, header.data(), headerSize);
        if (!headerRead.Ok() || !elf64 || ReadU16(header.data() + 18) != 183)
        {
            error = headerRead.Ok() ? "eh-frame-architecture-mismatch" : "elf-header-short-read";
            return false;
        }

        const uint64_t programOffset = elf64 ? ReadU64(header.data() + 0x20) : ReadU32(header.data() + 0x1C);
        const uint16_t programEntrySize = ReadU16(header.data() + (elf64 ? 0x36 : 0x2A));
        const uint16_t programCount = ReadU16(header.data() + (elf64 ? 0x38 : 0x2C));
        const size_t expectedEntrySize = elf64 ? 56 : 32;
        if (programEntrySize != expectedEntrySize || programCount == 0 ||
            programCount > kMaxProgramHeaders || programOffset < headerSize ||
            programOffset > kMaxProgramHeaderOffset || programOffset > UINTPTR_MAX - base ||
            !ContainsBytes(base + programOffset, uint64_t{programCount} * expectedEntrySize, base, image.End()))
        {
            error = "program-headers-invalid";
            return false;
        }

        const size_t programBytes = static_cast<size_t>(programCount) * expectedEntrySize;
        std::vector<uint8_t> programs(programBytes);
        const auto programRead = memory.ReadBytes(base + static_cast<uintptr_t>(programOffset),
                                                  programs.data(), programs.size());
        if (!programRead.Ok())
        {
            error = "program-headers-unreadable";
            return false;
        }

        bool haveLoad = false;
        uint64_t firstLoadVaddr = 0;
        bool haveEhFrame = false;
        uint64_t ehFrameVaddr = 0;
        uint64_t ehFrameAvailable = 0;
        for (size_t index = 0; index < programCount; ++index)
        {
            const ProgramView program = ReadProgram(programs.data() + index * expectedEntrySize, elf64);
            if (program.Type == kPtLoad && program.Offset == 0 && !haveLoad)
            {
                firstLoadVaddr = program.Vaddr;
                haveLoad = true;
            }
            if (program.Type == kPtGnuEhFrame && !haveEhFrame)
            {
                ehFrameVaddr = program.Vaddr;
                ehFrameAvailable = BackedBytes(program.Filesz, program.Memsz);
                haveEhFrame = true;
            }
        }

        if (!haveLoad || base < firstLoadVaddr || !haveEhFrame || ehFrameAvailable < kHeaderBytes)
        {
            error = "eh-frame-header-missing";
            return false;
        }

        const uint64_t loadBias = static_cast<uint64_t>(base) - firstLoadVaddr;
        if (ehFrameVaddr > UINTPTR_MAX - loadBias)
        {
            error = "eh-frame-address-overflow";
            return false;
        }
        const uint64_t section = loadBias + ehFrameVaddr;
        if (!ContainsBytes(section, kHeaderBytes, base, image.End()) ||
            !memory.IsReadable(static_cast<uintptr_t>(section), kHeaderBytes))
        {
            error = "eh-frame-header-unreadable";
            return false;
        }

        std::array<uint8_t, kHeaderBytes> tableHeader{};
        const auto tableHeaderRead = memory.ReadBytes(static_cast<uintptr_t>(section),
                                                      tableHeader.data(), tableHeader.size());
        if (!tableHeaderRead.Ok() || tableHeader[0] != kVersion ||
            tableHeader[1] != kEhFramePtrSdata4Datarel ||
            tableHeader[2] != kFdeCountUdata4 ||
            tableHeader[3] != kTableSdata4Datarel)
        {
            error = "eh-frame-encoding-unsupported";
            return false;
        }

        const uint32_t count = ReadU32(tableHeader.data() + 8);
        if (count == 0)
        {
            error = "eh-frame-empty";
            return false;
        }
        if (count > kMaxEhFrameEntries)
        {
            ++budgetHits_;
            error = "eh-frame-entry-budget-exhausted";
            return false;
        }
        const uint64_t table = section + kHeaderBytes;
        const uint64_t tableBytes = uint64_t{count} * kEntryBytes;
        if (tableBytes > ehFrameAvailable - kHeaderBytes ||
            !ContainsBytes(table, tableBytes, base, image.End()))
        {
            error = "eh-frame-table-truncated";
            return false;
        }

        constexpr size_t kChunkEntries = 1024;
        std::array<uint8_t, kChunkEntries * kEntryBytes> buffer{};
        std::vector<EhFrameEntry> entries;
        entries.reserve(count);
        size_t done = 0;
        uint64_t previousStart = 0;
        while (done < count)
        {
            const size_t chunk = std::min(kChunkEntries, static_cast<size_t>(count) - done);
            const uint64_t offset = static_cast<uint64_t>(done) * kEntryBytes;
            const auto read = memory.ReadBytes(static_cast<uintptr_t>(table + offset),
                                               buffer.data(), chunk * kEntryBytes);
            if (!read.Ok())
            {
                error = "eh-frame-table-read-failed";
                return false;
            }

            for (size_t index = 0; index < chunk; ++index)
            {
                int32_t delta = 0;
                std::memcpy(&delta, buffer.data() + index * kEntryBytes, sizeof(delta));
                int32_t fdeDelta = 0;
                std::memcpy(&fdeDelta, buffer.data() + index * kEntryBytes + 4, sizeof(fdeDelta));
                uint64_t start = 0;
                uint64_t fde = 0;
                if (!AddSigned(section, delta, start) || !AddSigned(section, fdeDelta, fde) ||
                    start <= previousStart || (start & 3u) != 0 ||
                    !ContainsBytes(start, 4, base, image.End()) || ExecutableLimit(start) < start + 4 ||
                    !ContainsBytes(fde, 8, base, image.End()) ||
                    !memory.IsReadable(static_cast<uintptr_t>(fde), 8))
                {
                    discarded_ += count;
                    error = "eh-frame-starts-invalid";
                    return false;
                }
                previousStart = start;
                entries.push_back({start, fde});
            }
            done += chunk;
        }
        elf64_ = elf64;
        ehFrames_ = std::move(entries);
        return true;
    }

    FunctionIndex FunctionIndex::Build(const ImageModel &image, std::string &error)
    {
        std::string rangeError;
        CodeRangeSet ranges = RecoverCodeRanges(image.Memory(), image.Module(), rangeError);
        FunctionIndex result = Build(image, ranges, error);
        if (!rangeError.empty() &&
            std::find(result.diagnostics_.begin(), result.diagnostics_.end(), rangeError) == result.diagnostics_.end())
            result.diagnostics_.push_back(rangeError);
        return result;
    }

    FunctionIndex FunctionIndex::Build(const ImageModel &image, const CodeRangeSet &ranges, std::string &error)
    {
        error.clear();
        FunctionIndex result;
        result.complete_ = ranges.Complete;
        result.rangeStats_ = ranges.Stats;
        result.budgetHits_ = ranges.Stats.BudgetExhaustions;
        result.diagnostics_ = ranges.Diagnostics;
        if (!image.IsValid())
        {
            result.complete_ = false;
            result.diagnostics_.push_back("image-invalid");
            error = "image-invalid";
            return result;
        }

        result.memory_ = &image.Memory();
        result.moduleBase_ = image.Base();
        result.moduleEnd_ = image.End();
        size_t rejectedMappings = 0;
        for (const auto &segment : image.Module().segments)
        {
            if (!segment.executable || segment.end <= segment.start)
                continue;
            const uint64_t start = std::max(segment.start, image.Base());
            const uint64_t end = std::min(segment.end, image.End());
            if (end <= start || !image.Memory().IsExecutable(static_cast<uintptr_t>(start),
                                                             static_cast<size_t>(end - start)))
            {
                result.complete_ = false;
                ++rejectedMappings;
                continue;
            }
            result.executable_.emplace_back(start, end);
        }
        std::sort(result.executable_.begin(), result.executable_.end());
        size_t mergedCount = 0;
        for (const auto &range : result.executable_)
        {
            if (mergedCount != 0 && range.first <= result.executable_[mergedCount - 1].second)
                result.executable_[mergedCount - 1].second = std::max(result.executable_[mergedCount - 1].second,
                                                                      range.second);
            else
                result.executable_[mergedCount++] = range;
        }
        result.executable_.resize(mergedCount);
        if (rejectedMappings != 0)
            result.diagnostics_.push_back("executable-mappings-rejected:" + std::to_string(rejectedMappings));
        if (result.executable_.empty())
        {
            result.complete_ = false;
            result.diagnostics_.push_back("executable-mappings-unavailable");
        }

        const auto countSource = [&result](const std::string &source)
        {
            const auto found = std::find_if(result.sources_.begin(), result.sources_.end(),
                                            [&source](const auto &entry)
                                            { return entry.first == source; });
            if (found == result.sources_.end())
                result.sources_.emplace_back(source, 1);
            else
                ++found->second;
        };
        result.entries_.reserve(ranges.Entries.size());
        for (FunctionRange entry : ranges.Entries)
        {
            if (entry.Source.empty())
                entry.Source = "unspecified";
            countSource(entry.Source);
            const uint64_t limit = result.ExecutableLimit(entry.Start);
            const bool arm64 = image.Module().architecture == module::ModuleArchitecture::Arm64;
            const bool arm32 = image.Module().architecture == module::ModuleArchitecture::Arm32;
            const size_t stride = entry.Mode == CodeMode::Thumb ? 2 : entry.Mode == CodeMode::Arm32 || entry.Mode == CodeMode::Arm64 ? 4
                                                                                                                                     : 1;
            if (limit == 0 || entry.Start < image.Base() || entry.Start > UINTPTR_MAX ||
                (entry.Start & (stride - 1)) != 0 || limit - entry.Start < stride ||
                (entry.End != 0 && (entry.End <= entry.Start || entry.End > image.End())))
            {
                ++result.discarded_;
                continue;
            }
            if ((arm64 && entry.Mode != CodeMode::Unknown && entry.Mode != CodeMode::Arm64) ||
                (arm32 && entry.Mode == CodeMode::Arm64) || (!arm64 && !arm32))
            {
                entry.Conflicted = true;
                entry.Mode = CodeMode::Unknown;
                entry.Confidence = CodeEvidenceConfidence::Unknown;
                ++result.modeConflicts_;
            }
            if (entry.End == 0 || entry.End > limit)
            {
                entry.End = limit;
                entry.ExtentPrecise = false;
            }
            if (entry.End - entry.Start < stride)
            {
                ++result.discarded_;
                continue;
            }
            result.entries_.push_back(std::move(entry));
        }

        if (image.Module().architecture == module::ModuleArchitecture::Arm64)
        {
            std::string ehError;
            if (result.ReadEhFrame(image, ehError))
            {
                result.entries_.reserve(result.entries_.size() + result.ehFrames_.size());
                for (size_t index = 0; index < result.ehFrames_.size(); ++index)
                {
                    FunctionRange entry;
                    entry.Start = result.ehFrames_[index].Start;
                    entry.End = result.ExecutableLimit(entry.Start);
                    if (index + 1 < result.ehFrames_.size())
                        entry.End = std::min(entry.End, result.ehFrames_[index + 1].Start);
                    entry.Mode = CodeMode::Arm64;
                    entry.Source = "gnu-eh-frame";
                    entry.Confidence = CodeEvidenceConfidence::Authoritative;
                    result.entries_.push_back(std::move(entry));
                }
                const auto found = std::find_if(result.sources_.begin(), result.sources_.end(),
                                                [](const auto &source)
                                                { return source.first == "gnu-eh-frame"; });
                if (found == result.sources_.end())
                    result.sources_.emplace_back("gnu-eh-frame", result.ehFrames_.size());
                else
                    found->second += result.ehFrames_.size();
            }
            else
            {
                result.diagnostics_.push_back(ehError);
                if (ehError != "eh-frame-header-missing" && ehError != "eh-frame-empty")
                    result.complete_ = false;
            }
        }

        std::sort(result.entries_.begin(), result.entries_.end(), [](const auto &left, const auto &right)
                  { return left.Start < right.Start; });
        std::vector<uint64_t> preciseClaims;
        preciseClaims.reserve(result.entries_.size());
        mergedCount = 0;
        for (size_t begin = 0; begin < result.entries_.size();)
        {
            size_t end = begin + 1;
            while (end < result.entries_.size() && result.entries_[end].Start == result.entries_[begin].Start)
                ++end;
            FunctionRange entry = std::move(result.entries_[begin]);
            uint64_t preciseEnd = entry.ExtentPrecise ? entry.End : 0;
            bool modeConflict = false;
            bool entryConflict = entry.Conflicted;
            for (size_t index = begin + 1; index < end; ++index)
            {
                const FunctionRange &other = result.entries_[index];
                AppendSource(entry.Source, other.Source);
                entry.End = std::min(entry.End, other.End);
                entryConflict = entryConflict || other.Conflicted;
                if (other.ExtentPrecise)
                {
                    if (preciseEnd != 0 && preciseEnd != other.End)
                        entryConflict = true;
                    preciseEnd = other.End;
                }
                if (entry.Mode != CodeMode::Unknown && other.Mode != CodeMode::Unknown && entry.Mode != other.Mode)
                    modeConflict = true;
                else if (entry.Mode == CodeMode::Unknown && other.Mode != CodeMode::Unknown)
                {
                    entry.Mode = other.Mode;
                    entry.Confidence = other.Confidence;
                }
                else if (entry.Mode == other.Mode)
                    entry.Confidence = std::max(entry.Confidence, other.Confidence);
            }
            entry.ExtentPrecise = preciseEnd != 0 && preciseEnd == entry.End;
            if (modeConflict || entryConflict)
            {
                result.modeConflicts_ += modeConflict;
                result.entryConflicts_ += entryConflict;
                entry.Conflicted = true;
                entry.Mode = CodeMode::Unknown;
                entry.Confidence = CodeEvidenceConfidence::Unknown;
                entry.ExtentPrecise = false;
            }
            preciseClaims.push_back(entry.CanUseForContract() ? preciseEnd : 0);
            result.entries_[mergedCount++] = std::move(entry);
            begin = end;
        }
        result.entries_.resize(mergedCount);

        // 未知模式区间不是硬边界，只有显式数据、冲突或另一已确认模式能截断入口的上界
        constexpr std::array<CodeMode, 3> modes{CodeMode::Arm64, CodeMode::Arm32, CodeMode::Thumb};
        std::array<std::vector<std::pair<uint64_t, uint64_t>>, modes.size()> barriers;
        for (const auto &range : ranges.Ranges)
        {
            if (range.End <= range.Start)
                continue;
            for (size_t index = 0; index < modes.size(); ++index)
                if (range.Conflicted || range.Mode == CodeMode::Data ||
                    (range.HasConfirmedMode() && range.Mode != modes[index]))
                    barriers[index].emplace_back(range.Start, range.End);
        }
        for (auto &modeBarriers : barriers)
        {
            std::sort(modeBarriers.begin(), modeBarriers.end());
            size_t count = 0;
            for (const auto &barrier : modeBarriers)
            {
                if (count != 0 && barrier.first <= modeBarriers[count - 1].second)
                    modeBarriers[count - 1].second = std::max(modeBarriers[count - 1].second, barrier.second);
                else
                    modeBarriers[count++] = barrier;
            }
            modeBarriers.resize(count);
        }
        for (size_t index = 0; index < result.entries_.size(); ++index)
        {
            FunctionRange &entry = result.entries_[index];
            const auto mode = std::find(modes.begin(), modes.end(), entry.Mode);
            if (mode == modes.end())
                continue;
            const auto &modeBarriers = barriers[static_cast<size_t>(mode - modes.begin())];
            const auto barrier = std::lower_bound(modeBarriers.begin(), modeBarriers.end(), entry.Start,
                                                  [](const auto &range, uint64_t start)
                                                  { return range.second <= start; });
            if (barrier == modeBarriers.end())
                continue;
            if (barrier->first <= entry.Start)
            {
                if (!entry.Conflicted)
                    ++result.modeConflicts_;
                entry.Conflicted = true;
                entry.Mode = CodeMode::Unknown;
                entry.Confidence = CodeEvidenceConfidence::Unknown;
                entry.ExtentPrecise = false;
                preciseClaims[index] = 0;
                AppendSource(entry.Source, "code-mode-conflict");
            }
            else
            {
                if (barrier->first < entry.End)
                {
                    entry.End = barrier->first;
                    entry.ExtentPrecise = false;
                }
                if (preciseClaims[index] > barrier->first)
                    preciseClaims[index] = barrier->first;
            }
        }

        // 两个可信入口不能同时声称互相重叠的精确函数范围
        size_t preciseIndex = result.entries_.size();
        uint64_t preciseEnd = 0;
        const auto conflictEntry = [&result](size_t index)
        {
            FunctionRange &entry = result.entries_[index];
            if (!entry.Conflicted)
                ++result.entryConflicts_;
            entry.Conflicted = true;
            entry.Mode = CodeMode::Unknown;
            entry.Confidence = CodeEvidenceConfidence::Unknown;
            entry.ExtentPrecise = false;
            AppendSource(entry.Source, "entry-overlap-conflict");
        };
        for (size_t index = 0; index < result.entries_.size(); ++index)
        {
            const FunctionRange &entry = result.entries_[index];
            if (!entry.CanUseForContract())
                continue;
            if (entry.Start < preciseEnd)
            {
                conflictEntry(preciseIndex);
                conflictEntry(index);
            }
            if (preciseClaims[index] > preciseEnd)
            {
                preciseIndex = index;
                preciseEnd = preciseClaims[index];
            }
        }
        uint64_t nextTrusted = 0;
        for (size_t index = result.entries_.size(); index-- > 0;)
        {
            FunctionRange &entry = result.entries_[index];
            if (nextTrusted != 0 && entry.End > nextTrusted)
            {
                entry.End = nextTrusted;
                entry.ExtentPrecise = false;
            }
            if (entry.CanUseForContract())
                nextTrusted = entry.Start;
        }
        for (size_t index = 0; index < result.entries_.size(); ++index)
            if (result.entries_[index].CanUseForContract())
                result.trusted_.push_back(index);
            else
                ++result.untrustedEntries_;
        if (result.untrustedEntries_ != 0)
            result.complete_ = false;

        if (!result.IsValid())
            error = "trusted-function-entries-missing";
        else if (!result.complete_)
            error = "function-index-incomplete";
        return result;
    }

    uint64_t FunctionIndex::FirstStart() const
    {
        return trusted_.empty() ? 0 : entries_[trusted_.front()].Start;
    }

    uint64_t FunctionIndex::LastStart() const
    {
        return trusted_.empty() ? 0 : entries_[trusted_.back()].Start;
    }

    bool FunctionIndex::StartAt(size_t index, uint64_t &start) const
    {
        if (index >= trusted_.size())
            return false;
        start = entries_[trusted_[index]].Start;
        return true;
    }

    bool FunctionIndex::EntryAt(size_t index, FunctionRange &out) const
    {
        if (index >= trusted_.size())
            return false;
        out = entries_[trusted_[index]];
        return true;
    }

    bool FunctionIndex::GetEntry(uint64_t start, FunctionRange &out) const
    {
        const auto entry = std::lower_bound(entries_.begin(), entries_.end(), start,
                                            [](const auto &range, uint64_t value)
                                            { return range.Start < value; });
        if (entry == entries_.end() || entry->Start != start)
            return false;
        out = *entry;
        return true;
    }

    bool FunctionIndex::ContainsStart(uint64_t start) const
    {
        FunctionRange entry;
        return GetEntry(start, entry) && entry.CanUseForContract();
    }

    bool FunctionIndex::CopyStarts(std::vector<uint64_t> &starts, std::string &error) const
    {
        starts.clear();
        error.clear();
        if (!IsValid())
        {
            error = "function-index-invalid";
            return false;
        }
        starts.reserve(trusted_.size());
        uint64_t previous = 0;
        for (size_t index : trusted_)
        {
            const FunctionRange &entry = entries_[index];
            if (!entry.CanUseForContract() || entry.Start <= previous ||
                !ContainsBytes(entry.Start, entry.End - entry.Start, moduleBase_, moduleEnd_) ||
                entry.End > ExecutableLimit(entry.Start))
            {
                starts.clear();
                error = "function-entries-invalid";
                return false;
            }
            starts.push_back(entry.Start);
            previous = entry.Start;
        }
        return true;
    }

    bool FunctionIndex::Find(uint64_t address, FunctionRange &out) const
    {
        if (!IsValid() || address < moduleBase_ || address >= moduleEnd_)
            return false;
        const auto after = std::upper_bound(entries_.begin(), entries_.end(), address,
                                            [](uint64_t value, const auto &entry)
                                            { return value < entry.Start; });
        if (after == entries_.begin())
            return false;
        const FunctionRange &entry = *std::prev(after);
        if (!entry.CanUseForContract() || address >= entry.End)
            return false;

        FunctionRange range = entry;
        const auto fde = std::lower_bound(ehFrames_.begin(), ehFrames_.end(), entry.Start,
                                          [](const auto &frame, uint64_t value)
                                          { return frame.Start < value; });
        if (fde != ehFrames_.end() && fde->Start == entry.Start)
        {
            FunctionRange decoded;
            bool conflicted = false;
            if (ReadFdeRange(entry.Start, fde->Fde, decoded, conflicted))
            {
                if (entry.ExtentPrecise && entry.End != decoded.End)
                    return false;
                range.End = std::min(entry.End, decoded.End);
                range.ExtentPrecise = range.End == decoded.End;
            }
            else if (conflicted)
            {
                return false;
            }
        }
        if (address >= range.End)
            return false;
        out = std::move(range);
        return true;
    }

    std::string FunctionIndex::DescribeStats() const
    {
        size_t precise = 0;
        for (size_t index : trusted_)
            precise += entries_[index].ExtentPrecise;
        std::string sources;
        for (const auto &[source, count] : sources_)
        {
            if (!sources.empty())
                sources += ',';
            sources += source + ':' + std::to_string(count);
        }
        std::string diagnostics;
        for (const auto &diagnostic : diagnostics_)
        {
            if (!diagnostics.empty())
                diagnostics += ',';
            diagnostics += diagnostic;
        }
        return "sources=" + (sources.empty() ? std::string("none") : sources) +
               " entries=" + std::to_string(entries_.size()) + " trusted_entries=" + std::to_string(Count()) +
               " untrusted_entries=" + std::to_string(untrustedEntries_) +
               " mode_conflicts=" + std::to_string(modeConflicts_) +
               " entry_conflicts=" + std::to_string(entryConflicts_) + " discarded=" + std::to_string(discarded_) +
               " extent_precise=" + std::to_string(precise) + " bounded=" + std::to_string(Count() - precise) +
               " lazy_fdes=" + std::to_string(ehFrames_.size()) + " budget_hits=" + std::to_string(budgetHits_) +
               " metadata_bytes=" + std::to_string(rangeStats_.MetadataBytesRead) + '/' +
               std::to_string(rangeStats_.MetadataByteBudget) +
               " symbols=" + std::to_string(rangeStats_.SymbolsVisited) + '/' + std::to_string(rangeStats_.SymbolBudget) +
               " exidx=" + std::to_string(rangeStats_.ExidxEntries) + '/' + std::to_string(rangeStats_.ExidxEntryBudget) +
               " hash_words=" + std::to_string(rangeStats_.HashWordsVisited) + '/' +
               std::to_string(rangeStats_.HashWordBudget) +
               " range_conflicts=" + std::to_string(rangeStats_.ConflictRanges) +
               " range_read_failures=" + std::to_string(rangeStats_.ReadFailures) +
               " eh_frame_budget=" + std::to_string(kMaxEhFrameEntries) +
               " complete=" + std::to_string(complete_) +
               " diagnostics=" + (diagnostics.empty() ? std::string("none") : diagnostics);
    }
} // namespace nextdumper::analysis
