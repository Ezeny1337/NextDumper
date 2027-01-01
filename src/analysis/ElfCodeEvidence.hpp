#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <set>
#include <utility>
#include <vector>

#include "nextdumper/analysis/CodeRanges.hpp"

namespace nextdumper::analysis::detail
{
    constexpr uint32_t kPtLoad = 1;
    constexpr uint32_t kPtDynamic = 2;
    constexpr uint32_t kPtArmExidx = 0x70000001;
    constexpr uint64_t kMaxSymbols = 4 * 1024 * 1024;
    constexpr uint64_t kMaxExidxEntries = 4 * 1024 * 1024;
    constexpr uint64_t kMaxHashWords = 16 * 1024 * 1024;
    constexpr uint64_t kMaxMetadataBytes = 128 * 1024 * 1024;
    constexpr uint64_t kMaxPrologueBytes = 4 * 1024 * 1024;

    inline uint16_t U16(const uint8_t *data)
    {
        return static_cast<uint16_t>(data[0] | uint16_t{data[1]} << 8);
    }

    inline uint32_t U32(const uint8_t *data)
    {
        return uint32_t{U16(data)} | uint32_t{U16(data + 2)} << 16;
    }

    inline uint64_t U64(const uint8_t *data)
    {
        return uint64_t{U32(data)} | uint64_t{U32(data + 4)} << 32;
    }

    inline bool Add(uint64_t base, uint64_t offset, uint64_t &value)
    {
        if (base > UINT64_MAX - offset)
            return false;
        value = base + offset;
        return value <= UINTPTR_MAX;
    }

    inline bool Prel31(uint32_t value, uint64_t field, uint64_t &target)
    {
        if (value & 0x80000000u)
            return false;
        const int64_t offset = (value & 0x40000000u) ? static_cast<int64_t>(value) - 0x80000000LL : value;
        if (offset < 0)
        {
            const uint64_t distance = static_cast<uint64_t>(-offset);
            if (field < distance)
                return false;
            target = field - distance;
            return target <= UINTPTR_MAX;
        }
        return Add(field, static_cast<uint64_t>(offset), target);
    }

    struct ElfProgram
    {
        uint32_t Type = 0;
        uint64_t Offset = 0, Vaddr = 0, Filesz = 0, Memsz = 0;
    };

    struct ElfSection
    {
        uint32_t Type = 0, Link = 0;
        uint64_t Flags = 0, Address = 0, Offset = 0, Size = 0, EntrySize = 0;
    };

    struct ElfFunction
    {
        uint64_t Start = 0, Size = 0;
        uint32_t Section = 0;
        CodeMode Mode = CodeMode::Unknown;
        std::string Source;
    };

    struct ElfMapping
    {
        uint64_t Start = 0;
        uint32_t Section = 0;
        CodeMode Mode = CodeMode::Unknown;
        std::string Source;
        uint64_t Table = 0;
    };

    struct ElfExidx
    {
        uint64_t Start = 0;
        bool Thumb = false;
        bool ThumbConflict = false;
        bool CantUnwind = false;
        bool DescriptorValid = false;
    };

    class MappedElfCodeEvidence
    {
    public:
        MappedElfCodeEvidence(const MemoryView &memory, const module::ModuleImage &module, CodeRangeSet &set)
            : memory_(memory), module_(module), set_(set)
        {
            set_.Stats.MetadataByteBudget = kMaxMetadataBytes;
            set_.Stats.SymbolBudget = kMaxSymbols;
            set_.Stats.ExidxEntryBudget = kMaxExidxEntries;
            set_.Stats.HashWordBudget = kMaxHashWords;
            set_.Stats.PrologueByteBudget = kMaxPrologueBytes;
        }

        std::vector<ElfProgram> Programs;
        std::vector<ElfSection> Sections;
        std::vector<ElfFunction> Functions;
        std::vector<ElfMapping> Mappings;
        std::vector<ElfExidx> Exidx;
        uint64_t LoadBias = 0;

        void Note(const std::string &reason, bool incomplete = false)
        {
            if (incomplete)
                set_.Complete = false;
            if (std::find(set_.Diagnostics.begin(), set_.Diagnostics.end(), reason) == set_.Diagnostics.end())
                set_.Diagnostics.push_back(reason);
        }

        bool Budget(const char *reason)
        {
            if (std::find(set_.Diagnostics.begin(), set_.Diagnostics.end(), reason) == set_.Diagnostics.end())
                ++set_.Stats.BudgetExhaustions;
            Note(reason, true);
            return false;
        }

        bool Initialize(std::string &error)
        {
            if (!module_.IsValid())
            {
                error = "module-invalid";
                return false;
            }
            std::array<uint8_t, 64> header{};
            if (!Read(module_.base, header.data(), 52, "elf-header-unreadable"))
            {
                error = "elf-header-unreadable";
                return false;
            }
            elf64_ = header[4] == 2;
            if (std::memcmp(header.data(), "\177ELF", 4) != 0 || header[5] != 1 || header[6] != 1 ||
                (!elf64_ && header[4] != 1) || (elf64_ && !Read(module_.base + 52, header.data() + 52, 12, "elf-header-unreadable")))
            {
                error = "elf-header-invalid-or-unsupported";
                return false;
            }
            if ((U16(header.data() + 16) != 2 && U16(header.data() + 16) != 3) ||
                U16(header.data() + 18) != (elf64_ ? 183 : 40) || U32(header.data() + 20) != 1 ||
                U16(header.data() + (elf64_ ? 52 : 40)) != (elf64_ ? 64 : 52) ||
                (module_.architecture == module::ModuleArchitecture::Arm32 && elf64_) ||
                (module_.architecture == module::ModuleArchitecture::Arm64 && !elf64_))
            {
                error = "elf-architecture-mismatch";
                return false;
            }
            const uint64_t offset = elf64_ ? U64(header.data() + 32) : U32(header.data() + 28);
            const uint16_t entrySize = U16(header.data() + (elf64_ ? 54 : 42));
            const uint16_t count = U16(header.data() + (elf64_ ? 56 : 44));
            uint64_t address = 0;
            if (entrySize != (elf64_ ? 56 : 32) || !count || count > 1024 || offset > 1024 * 1024 ||
                !Add(module_.base, offset, address))
            {
                error = "program-headers-invalid";
                return false;
            }
            std::vector<uint8_t> raw(static_cast<size_t>(count) * entrySize);
            if (!Read(address, raw.data(), raw.size(), "program-headers-unreadable"))
            {
                error = "program-headers-unreadable";
                return false;
            }
            for (size_t index = 0; index < count; ++index)
            {
                const uint8_t *p = raw.data() + index * entrySize;
                ElfProgram program;
                program.Type = U32(p);
                program.Offset = elf64_ ? U64(p + 8) : U32(p + 4);
                program.Vaddr = elf64_ ? U64(p + 16) : U32(p + 8);
                program.Filesz = elf64_ ? U64(p + 32) : U32(p + 16);
                program.Memsz = elf64_ ? U64(p + 40) : U32(p + 20);
                if (program.Filesz > program.Memsz || program.Offset > UINT64_MAX - program.Filesz ||
                    program.Vaddr > UINT64_MAX - program.Memsz)
                {
                    error = "program-segment-invalid";
                    return false;
                }
                Programs.push_back(program);
            }
            const auto first = std::find_if(Programs.begin(), Programs.end(), [](const ElfProgram &p)
                                            { return p.Type == kPtLoad && p.Offset == 0; });
            if (first == Programs.end() || first->Vaddr > module_.base || offset > first->Filesz ||
                raw.size() > first->Filesz - offset)
            {
                error = "load-segment-missing-or-program-headers-unmapped";
                return false;
            }
            LoadBias = module_.base - first->Vaddr;
            sectionOffset_ = elf64_ ? U64(header.data() + 40) : U32(header.data() + 32);
            sectionSize_ = U16(header.data() + (elf64_ ? 58 : 46));
            sectionCount_ = U16(header.data() + (elf64_ ? 60 : 48));
            return true;
        }

        void Collect()
        {
            ReadSections();
            for (const auto &section : Sections)
                if (section.Type == 2 || section.Type == 11)
                    ReadSectionSymbols(section);
            ReadDynamicSymbols();
            if (module_.architecture == module::ModuleArchitecture::Arm32)
                ReadExidx();
            if (Functions.empty())
                Note("function-symbol-evidence-unavailable");
            if (Mappings.empty() && module_.architecture == module::ModuleArchitecture::Arm32)
                Note("section-scoped-mapping-symbols-unavailable");
        }

        bool SectionBounds(uint32_t index, uint64_t &start, uint64_t &end) const
        {
            if (index >= Sections.size())
                return false;
            const auto &section = Sections[index];
            return (section.Flags & 2) && Add(LoadBias, section.Address, start) &&
                   Add(start, section.Size, end) && end > start;
        }

    private:
        bool Read(uint64_t address, void *buffer, size_t size, const char *reason)
        {
            if (!size)
                return true;
            if (size > kMaxMetadataBytes - set_.Stats.MetadataBytesRead)
                return Budget("metadata-byte-budget-exhausted");
            if (address > UINTPTR_MAX || size > UINTPTR_MAX - address ||
                !module_.IsReadable(static_cast<uintptr_t>(address), size) ||
                !memory_.IsReadable(static_cast<uintptr_t>(address), size))
            {
                Note(reason, true);
                return false;
            }
            set_.Stats.MetadataBytesRead += size;
            if (!memory_.ReadBytes(static_cast<uintptr_t>(address), buffer, size).Ok())
            {
                ++set_.Stats.ReadFailures;
                Note(reason, true);
                return false;
            }
            return true;
        }

        bool FileAddress(uint64_t offset, uint64_t &address, uint64_t &available) const
        {
            bool found = false;
            available = 0;
            for (const auto &program : Programs)
            {
                if (program.Type != kPtLoad || offset < program.Offset || offset - program.Offset >= program.Filesz)
                    continue;
                uint64_t base = 0, candidate = 0;
                if (!Add(LoadBias, program.Vaddr, base) || !Add(base, offset - program.Offset, candidate))
                    return false;
                if (found && candidate != address)
                    return false;
                found = true;
                address = candidate;
                available = std::max(available, program.Filesz - (offset - program.Offset));
            }
            return found;
        }

        // sh_offset 是文件位置，不能直接加到 module.base，只接受实际 PT_LOAD 文件覆盖
        bool ReadFile(uint64_t offset, void *buffer, size_t size, const char *reason)
        {
            if (size > UINT64_MAX - offset)
            {
                Note(reason, true);
                return false;
            }
            auto *out = static_cast<uint8_t *>(buffer);
            while (size)
            {
                uint64_t address = 0, available = 0;
                if (!FileAddress(offset, address, available))
                {
                    Note(reason, true);
                    return false;
                }
                const size_t chunk = static_cast<size_t>(std::min<uint64_t>(available, size));
                if (!Read(address, out, chunk, reason))
                    return false;
                offset += chunk;
                out += chunk;
                size -= chunk;
            }
            return true;
        }

        bool ReadTable(bool file, uint64_t base, uint64_t offset, void *buffer, size_t size, const char *reason)
        {
            if (base > UINT64_MAX - offset)
            {
                Note(reason, true);
                return false;
            }
            return file ? ReadFile(base + offset, buffer, size, reason) : Read(base + offset, buffer, size, reason);
        }

        void ReadSections()
        {
            if (!sectionOffset_ && !sectionCount_)
            {
                Note("section-headers-absent");
                return;
            }
            if (!sectionOffset_ || !sectionCount_ || sectionSize_ != (elf64_ ? 64 : 40))
            {
                Note("section-headers-invalid-or-extended-numbering-unsupported", true);
                return;
            }
            std::vector<uint8_t> raw(static_cast<size_t>(sectionCount_) * sectionSize_);
            if (!ReadFile(sectionOffset_, raw.data(), raw.size(), "section-headers-not-mapped-or-unreadable"))
                return;
            Sections.reserve(sectionCount_);
            for (size_t index = 0; index < sectionCount_; ++index)
            {
                const uint8_t *p = raw.data() + index * sectionSize_;
                ElfSection section;
                section.Type = U32(p + 4);
                section.Flags = elf64_ ? U64(p + 8) : U32(p + 8);
                section.Address = elf64_ ? U64(p + 16) : U32(p + 12);
                section.Offset = elf64_ ? U64(p + 24) : U32(p + 16);
                section.Size = elf64_ ? U64(p + 32) : U32(p + 20);
                section.Link = U32(p + (elf64_ ? 40 : 24));
                section.EntrySize = elf64_ ? U64(p + 56) : U32(p + 36);
                Sections.push_back(section);
            }
        }

        bool MappingName(bool file, uint64_t strings, uint64_t stringSize, uint32_t name, CodeMode &mode)
        {
            mode = CodeMode::Unknown;
            if (name >= stringSize)
            {
                Note("symbol-string-offset-out-of-range", true);
                return false;
            }
            std::array<uint8_t, 256> text{};
            const size_t prefix = static_cast<size_t>(std::min<uint64_t>(3, stringSize - name));
            if (!ReadTable(file, strings, name, text.data(), prefix, "mapping-symbol-name-unreadable"))
                return false;
            if (prefix < 2 || text[0] != '$' || (text[1] != 'a' && text[1] != 't' && text[1] != 'd'))
                return true;
            if (prefix < 3)
            {
                Note("mapping-symbol-name-unterminated", true);
                return false;
            }
            if (text[2] != 0 && text[2] != '.')
                return true;
            if (text[2] == '.')
            {
                const size_t length = static_cast<size_t>(std::min<uint64_t>(text.size(), stringSize - name));
                if (!ReadTable(file, strings, name, text.data(), length, "mapping-symbol-name-unreadable"))
                    return false;
                if (std::find(text.begin() + 3, text.begin() + length, uint8_t{0}) == text.begin() + length)
                {
                    Note("mapping-symbol-name-unterminated-or-limit", true);
                    return false;
                }
            }
            mode = text[1] == 'a' ? CodeMode::Arm32 : text[1] == 't' ? CodeMode::Thumb
                                                                     : CodeMode::Data;
            return true;
        }

        bool Symbols(bool file, uint64_t symbols, uint64_t count, uint64_t strings, uint64_t stringSize,
                     const char *source)
        {
            const size_t entrySize = elf64_ ? 24 : 16;
            const uint64_t remaining = kMaxSymbols - set_.Stats.SymbolsVisited;
            const uint64_t limit = std::min(count, remaining);
            bool complete = count <= remaining;
            if (!complete)
                Budget("symbol-entry-budget-exhausted");
            std::vector<ElfMapping> mappings;
            std::array<uint8_t, 24 * 2048> raw{};
            for (uint64_t first = 0; first < limit;)
            {
                const size_t entries = static_cast<size_t>(std::min<uint64_t>(2048, limit - first));
                if (!ReadTable(file, symbols, first * entrySize, raw.data(), entries * entrySize,
                               "symbol-table-not-mapped-or-unreadable"))
                {
                    complete = false;
                    break;
                }
                for (size_t index = 0; index < entries; ++index)
                {
                    ++set_.Stats.SymbolsVisited;
                    const uint8_t *p = raw.data() + index * entrySize;
                    const uint32_t name = U32(p);
                    const uint8_t info = p[elf64_ ? 4 : 12];
                    const uint16_t section = U16(p + (elf64_ ? 6 : 14));
                    const uint64_t value = elf64_ ? U64(p + 8) : U32(p + 4);
                    const uint64_t size = elf64_ ? U64(p + 16) : U32(p + 8);
                    if (!section)
                        continue;
                    if (section == 0xFFFF)
                    {
                        Note("symbol-extended-section-index-unsupported", true);
                        complete = false;
                        continue;
                    }
                    if ((info & 15) == 2)
                    {
                        if (section >= 0xFF00 && section != 0xFFF1)
                            continue;
                        uint64_t start = 0;
                        const bool thumb = !elf64_ && (value & 1);
                        const uint64_t codeValue = !elf64_ ? value & ~uint64_t{1} : value;
                        if (!Add(section == 0xFFF1 ? 0 : LoadBias, codeValue, start) ||
                            !module_.IsExecutable(static_cast<uintptr_t>(start)))
                        {
                            Note("function-symbol-address-not-executable", true);
                            continue;
                        }
                        if (!Sections.empty() && section < 0xFF00)
                        {
                            uint64_t low = 0, high = 0;
                            if (!SectionBounds(section, low, high) || !(Sections[section].Flags & 4) ||
                                start < low || start >= high)
                            {
                                Note("function-symbol-section-mismatch", true);
                                continue;
                            }
                        }
                        const CodeMode mode = elf64_ ? CodeMode::Arm64 : thumb ? CodeMode::Thumb
                                                                               : CodeMode::Arm32;
                        if (start % (mode == CodeMode::Thumb ? 2 : 4))
                        {
                            Note("function-symbol-alignment-invalid", true);
                            continue;
                        }
                        Functions.push_back({start, size, section, mode, source});
                        ++set_.Stats.FunctionSymbols;
                    }
                    else if (!elf64_ && info == 0 && size == 0 && name)
                    {
                        CodeMode mode = CodeMode::Unknown;
                        if (!MappingName(file, strings, stringSize, name, mode))
                        {
                            complete = false;
                            continue;
                        }
                        if (mode == CodeMode::Unknown)
                            continue;
                        uint64_t start = 0, low = 0, high = 0;
                        if (section >= 0xFF00 || !SectionBounds(section, low, high) ||
                            !(Sections[section].Flags & 4) || !Add(LoadBias, value, start) ||
                            start < low || start > high ||
                            (mode != CodeMode::Data && start % (mode == CodeMode::Arm32 ? 4 : 2)))
                        {
                            Note("mapping-symbol-section-or-alignment-unavailable", true);
                            complete = false;
                            continue;
                        }
                        mappings.push_back({start, section, mode, source, symbols});
                        ++set_.Stats.MappingSymbols;
                    }
                }
                first += entries;
            }
            // 部分符号表不能证明下一个 mapping 边界，故不向未枚举部分传播模式
            if (complete)
                Mappings.insert(Mappings.end(), std::make_move_iterator(mappings.begin()),
                                std::make_move_iterator(mappings.end()));
            else if (!mappings.empty())
                Note("incomplete-symbol-table-mapping-coverage-discarded");
            return complete;
        }

        void ReadSectionSymbols(const ElfSection &section)
        {
            if (section.EntrySize != (elf64_ ? 24u : 16u) || section.Size % section.EntrySize ||
                section.Offset > UINT64_MAX - section.Size || section.Link >= Sections.size() ||
                Sections[section.Link].Type != 3)
            {
                Note("section-symbol-table-invalid", true);
                return;
            }
            const auto &strings = Sections[section.Link];
            if (!strings.Size || strings.Offset > UINT64_MAX - strings.Size)
            {
                Note("section-symbol-string-table-invalid", true);
                return;
            }
            ++set_.Stats.SectionSymbolTables;
            if (Symbols(true, section.Offset, section.Size / section.EntrySize, strings.Offset, strings.Size,
                        section.Type == 2 ? "mapped-elf-symtab" : "mapped-elf-dynsym"))
            {
                uint64_t address = 0, available = 0;
                if (FileAddress(section.Offset, address, available))
                    completeSymbolTables_.insert(address);
            }
        }

        bool HashRead(uint64_t base, uint64_t offset, uint32_t *buffer, size_t words)
        {
            if (words > kMaxHashWords - set_.Stats.HashWordsVisited)
                return Budget("dynamic-hash-word-budget-exhausted");
            set_.Stats.HashWordsVisited += words;
            return ReadTable(false, base, offset, buffer, words * 4, "dynamic-hash-not-mapped-or-unreadable");
        }

        uint64_t SysvCount(uint64_t table)
        {
            std::array<uint32_t, 2> header{};
            if (!HashRead(table, 0, header.data(), header.size()))
                return 0;
            const uint64_t buckets = header[0], chains = header[1];
            if (!buckets || !chains || buckets > kMaxSymbols || chains > kMaxSymbols)
            {
                Note("dynamic-sysv-hash-header-invalid", true);
                return 0;
            }
            std::vector<uint32_t> words(static_cast<size_t>(buckets + chains));
            if (!HashRead(table, 8, words.data(), words.size()))
                return 0;
            if (std::any_of(words.begin(), words.end(), [chains](uint32_t value)
                            { return value >= chains; }))
            {
                Note("dynamic-sysv-hash-index-out-of-range", true);
                return 0;
            }
            return chains;
        }

        uint64_t GnuCount(uint64_t table)
        {
            std::array<uint32_t, 4> header{};
            if (!HashRead(table, 0, header.data(), header.size()))
                return 0;
            const auto [bucketCount, first, bloomCount, shift] = header;
            if (!bucketCount || bucketCount > kMaxSymbols || first > kMaxSymbols || !bloomCount ||
                bloomCount > kMaxSymbols || (bloomCount & (bloomCount - 1)) || shift >= 32)
            {
                Note("dynamic-gnu-hash-header-invalid", true);
                return 0;
            }
            std::vector<uint32_t> bloom(static_cast<size_t>(bloomCount) * (elf64_ ? 2 : 1));
            std::vector<uint32_t> buckets(bucketCount);
            const uint64_t bucketOffset = 16 + uint64_t{bloom.size()} * 4;
            const uint64_t chainOffset = bucketOffset + uint64_t{bucketCount} * 4;
            if (!HashRead(table, 16, bloom.data(), bloom.size()) ||
                !HashRead(table, bucketOffset, buckets.data(), buckets.size()))
                return 0;
            const uint32_t last = *std::max_element(buckets.begin(), buckets.end());
            if (!last)
                return first;
            if (last < first || last >= kMaxSymbols ||
                std::any_of(buckets.begin(), buckets.end(), [first](uint32_t value)
                            { return value && value < first; }))
            {
                Note("dynamic-gnu-hash-bucket-invalid", true);
                return 0;
            }
            uint64_t count = last;
            bool terminated = false;
            for (; count < kMaxSymbols; ++count)
            {
                uint32_t chain = 0;
                if (!HashRead(table, chainOffset + (count - first) * 4, &chain, 1))
                    return 0;
                if (chain & 1)
                {
                    ++count;
                    terminated = true;
                    break;
                }
            }
            if (!terminated)
            {
                Budget("dynamic-gnu-hash-chain-budget-exhausted");
                return 0;
            }
            std::vector<uint32_t> chains(static_cast<size_t>(count - first));
            if (!HashRead(table, chainOffset, chains.data(), chains.size()))
                return 0;
            std::sort(buckets.begin(), buckets.end());
            buckets.erase(std::remove(buckets.begin(), buckets.end(), 0), buckets.end());
            buckets.erase(std::unique(buckets.begin(), buckets.end()), buckets.end());
            for (size_t index = 0; index < buckets.size(); ++index)
            {
                const uint64_t end = index + 1 < buckets.size() ? buckets[index + 1] : count;
                for (uint64_t at = buckets[index]; at < end; ++at)
                    if (bool(chains[at - first] & 1) != (at + 1 == end))
                    {
                        Note("dynamic-gnu-hash-chain-boundary-invalid", true);
                        return 0;
                    }
            }
            return count;
        }

        void ReadDynamicSymbols()
        {
            const auto dynamic = std::find_if(Programs.begin(), Programs.end(), [](const ElfProgram &p)
                                              { return p.Type == kPtDynamic; });
            if (dynamic == Programs.end())
            {
                Note("dynamic-section-absent");
                return;
            }
            const size_t entrySize = elf64_ ? 16 : 8;
            uint64_t address = 0;
            if (!dynamic->Filesz || dynamic->Filesz % entrySize || dynamic->Filesz > 1024 * 1024 ||
                !Add(LoadBias, dynamic->Vaddr, address))
            {
                Note("dynamic-section-invalid-or-limit", true);
                return;
            }
            std::vector<uint8_t> raw(static_cast<size_t>(dynamic->Filesz));
            if (!Read(address, raw.data(), raw.size(), "dynamic-section-not-mapped-or-unreadable"))
                return;
            uint64_t symbols = 0, strings = 0, stringSize = 0, symbolSize = 0, sysv = 0, gnu = 0;
            bool terminated = false, conflict = false;
            const auto assign = [&](uint64_t &target, uint64_t value)
            {
                if (target && target != value)
                    conflict = true;
                target = value;
            };
            for (size_t offset = 0; offset < raw.size(); offset += entrySize)
            {
                const uint64_t tag = elf64_ ? U64(raw.data() + offset) : U32(raw.data() + offset);
                const uint64_t value = elf64_ ? U64(raw.data() + offset + 8) : U32(raw.data() + offset + 4);
                if (!tag)
                {
                    terminated = true;
                    break;
                }
                switch (tag)
                {
                case 4:
                    assign(sysv, value);
                    break;
                case 5:
                    assign(strings, value);
                    break;
                case 6:
                    assign(symbols, value);
                    break;
                case 10:
                    assign(stringSize, value);
                    break;
                case 11:
                    assign(symbolSize, value);
                    break;
                case 0x6FFFFEF5:
                    assign(gnu, value);
                    break;
                default:
                    break;
                }
            }
            if (!terminated || conflict)
            {
                Note("dynamic-section-unterminated-or-conflicting", true);
                return;
            }
            if (!symbols)
            {
                Note("dynamic-symbol-table-absent");
                return;
            }
            if (!strings || !stringSize || symbolSize != (elf64_ ? 24u : 16u) ||
                !Add(LoadBias, symbols, symbols) || !Add(LoadBias, strings, strings) ||
                (sysv && !Add(LoadBias, sysv, sysv)) || (gnu && !Add(LoadBias, gnu, gnu)))
            {
                Note("dynamic-symbol-metadata-invalid", true);
                return;
            }
            if (completeSymbolTables_.contains(symbols))
                return;
            ++set_.Stats.DynamicSymbolTables;
            const uint64_t sysvCount = sysv ? SysvCount(sysv) : 0;
            const uint64_t gnuCount = gnu ? GnuCount(gnu) : 0;
            if (sysvCount && gnuCount && sysvCount != gnuCount)
            {
                Note("dynamic-symbol-count-conflict", true);
                return;
            }
            const uint64_t count = sysvCount ? sysvCount : gnuCount;
            if (!count)
            {
                Note("dynamic-symbol-count-unavailable", true);
                return;
            }
            Symbols(false, symbols, count, strings, stringSize, "mapped-elf-dynsym");
        }

        void ReadExidx()
        {
            bool present = false;
            for (const auto &program : Programs)
            {
                if (program.Type != kPtArmExidx)
                    continue;
                present = true;
                uint64_t table = 0;
                if (!program.Filesz || program.Filesz % 8 || !Add(LoadBias, program.Vaddr, table))
                {
                    Note("arm-exidx-table-invalid", true);
                    continue;
                }
                const uint64_t count = program.Filesz / 8;
                const uint64_t limit = std::min(count, kMaxExidxEntries - set_.Stats.ExidxEntries);
                if (limit != count)
                    Budget("arm-exidx-entry-budget-exhausted");
                std::array<uint8_t, 8 * 2048> raw{};
                uint64_t previous = 0;
                for (uint64_t first = 0; first < limit;)
                {
                    const size_t entries = static_cast<size_t>(std::min<uint64_t>(2048, limit - first));
                    if (!ReadTable(false, table, first * 8, raw.data(), entries * 8,
                                   "arm-exidx-not-mapped-or-unreadable"))
                        break;
                    for (size_t index = 0; index < entries; ++index)
                    {
                        ++set_.Stats.ExidxEntries;
                        const uint8_t *p = raw.data() + index * 8;
                        uint64_t field = 0, start = 0;
                        if (!Add(table, (first + index) * 8, field) || !Prel31(U32(p), field, start))
                        {
                            Note("arm-exidx-prel31-invalid", true);
                            continue;
                        }
                        const bool thumb = (start & 1) != 0;
                        start &= ~uint64_t{1};
                        if (start <= previous)
                        {
                            Note("arm-exidx-starts-not-increasing", true);
                            continue;
                        }
                        previous = start;
                        const uint32_t descriptor = U32(p + 4);
                        // inline compact model 的 personality index 0/1/2 均由 EHABI 分配给 C/C++
                        const uint8_t compactPersonality = static_cast<uint8_t>((descriptor >> 24) & 0x0Fu);
                        bool valid = descriptor == 1 ||
                                     ((descriptor & 0x80000000u) != 0 &&
                                      (descriptor & 0x70000000u) == 0 && compactPersonality <= 2);
                        if (!(descriptor & 0x80000000u) && descriptor != 1)
                        {
                            uint64_t extab = 0;
                            valid = descriptor != 0 && Prel31(descriptor, field + 4, extab) &&
                                    extab % 4 == 0 && module_.IsReadable(static_cast<uintptr_t>(extab), 4) &&
                                    memory_.IsReadable(static_cast<uintptr_t>(extab), 4);
                        }
                        if (!valid)
                            Note("arm-exidx-descriptor-invalid-or-unmapped", true);
                        // CANTUNWIND 和页内尾哨兵也保留为上界，但不因此成为函数入口
                        Exidx.push_back({start, thumb, false, descriptor == 1, valid});
                    }
                    first += entries;
                }
            }
            if (!present)
                Note("arm-exidx-absent");
        }

        const MemoryView &memory_;
        const module::ModuleImage &module_;
        CodeRangeSet &set_;
        bool elf64_ = false;
        uint64_t sectionOffset_ = 0;
        uint16_t sectionSize_ = 0, sectionCount_ = 0;
        std::set<uint64_t> completeSymbolTables_;
    };
} // namespace nextdumper::analysis::detail
