#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "nextdumper/analysis/CodeRanges.hpp"
#include "nextdumper/analysis/ImageModel.hpp"
#include "nextdumper/analysis/MemoryView.hpp"

namespace nextdumper::analysis
{
    using FunctionRange = CodeEntryEvidence;

    class FunctionIndex
    {
    public:
        FunctionIndex() = default;

        [[nodiscard]] static FunctionIndex Build(const ImageModel &image, std::string &error);
        [[nodiscard]] static FunctionIndex Build(const ImageModel &image, const CodeRangeSet &ranges,
                                                 std::string &error);

        [[nodiscard]] bool IsValid() const { return memory_ != nullptr && !trusted_.empty(); }
        [[nodiscard]] bool IsComplete() const { return complete_; }
        [[nodiscard]] size_t Count() const { return trusted_.size(); }
        [[nodiscard]] size_t UntrustedEntryCount() const { return untrustedEntries_; }
        [[nodiscard]] uint64_t FirstStart() const;
        [[nodiscard]] uint64_t LastStart() const;

        [[nodiscard]] bool StartAt(size_t index, uint64_t &start) const;
        [[nodiscard]] bool EntryAt(size_t index, FunctionRange &out) const;
        [[nodiscard]] bool GetEntry(uint64_t start, FunctionRange &out) const;
        [[nodiscard]] bool ContainsStart(uint64_t start) const;
        [[nodiscard]] const std::vector<FunctionRange> &Entries() const { return entries_; }
        [[nodiscard]] bool Find(uint64_t address, FunctionRange &out) const;
        [[nodiscard]] bool CopyStarts(std::vector<uint64_t> &starts, std::string &error) const;
        [[nodiscard]] std::string DescribeStats() const;

    private:
        struct EhFrameEntry
        {
            uint64_t Start = 0;
            uint64_t Fde = 0;
        };

        [[nodiscard]] bool ReadEhFrame(const ImageModel &image, std::string &error);
        [[nodiscard]] bool ReadFdeRange(uint64_t expectedStart, uint64_t fde, FunctionRange &out,
                                        bool &conflicted) const;
        [[nodiscard]] uint64_t ExecutableLimit(uint64_t address) const;

        const MemoryView *memory_ = nullptr;
        uintptr_t moduleBase_ = 0;
        uintptr_t moduleEnd_ = 0;
        bool elf64_ = false;
        bool complete_ = true;
        size_t modeConflicts_ = 0;
        size_t entryConflicts_ = 0;
        size_t discarded_ = 0;
        size_t untrustedEntries_ = 0;
        size_t budgetHits_ = 0;
        std::vector<FunctionRange> entries_;
        std::vector<size_t> trusted_;
        std::vector<EhFrameEntry> ehFrames_;
        std::vector<std::pair<uint64_t, uint64_t>> executable_;
        std::vector<std::pair<std::string, size_t>> sources_;
        std::vector<std::string> diagnostics_;
        CodeEvidenceStats rangeStats_{};
    };
} // namespace nextdumper::analysis
