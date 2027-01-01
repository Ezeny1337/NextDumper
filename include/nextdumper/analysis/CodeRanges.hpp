#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "nextdumper/analysis/InstructionDecoder.hpp"
#include "nextdumper/analysis/MemoryView.hpp"
#include "nextdumper/module/ModuleImage.hpp"

namespace nextdumper::analysis
{
    enum class CodeEvidenceConfidence : uint8_t
    {
        Unknown,
        Inferred,
        Corroborated,
        Authoritative,
    };

    [[nodiscard]] inline const char *CodeEvidenceConfidenceName(CodeEvidenceConfidence confidence)
    {
        switch (confidence)
        {
        case CodeEvidenceConfidence::Unknown:
            return "unknown";
        case CodeEvidenceConfidence::Inferred:
            return "inferred";
        case CodeEvidenceConfidence::Corroborated:
            return "corroborated";
        case CodeEvidenceConfidence::Authoritative:
            return "authoritative";
        }
        return "unknown";
    }

    struct CodeEntryEvidence
    {
        uint64_t Start = 0;
        uint64_t End = 0;
        CodeMode Mode = CodeMode::Unknown;
        std::string Source;
        CodeEvidenceConfidence Confidence = CodeEvidenceConfidence::Unknown;
        bool ExtentPrecise = false;
        bool Conflicted = false;

        [[nodiscard]] bool CanUseForContract() const
        {
            return !Conflicted && Start != 0 && End > Start &&
                   Confidence >= CodeEvidenceConfidence::Corroborated &&
                   (Mode == CodeMode::Arm64 || Mode == CodeMode::Arm32 || Mode == CodeMode::Thumb) &&
                   End - Start >= (Mode == CodeMode::Thumb ? 2u : 4u);
        }
    };

    struct CodeRange
    {
        uint64_t Start = 0;
        uint64_t End = 0;
        CodeMode Mode = CodeMode::Unknown;
        std::string Source;
        bool Precise = false;
        CodeEvidenceConfidence ModeConfidence = CodeEvidenceConfidence::Unknown;
        std::string ModeSource;
        bool Conflicted = false;

        [[nodiscard]] bool HasConfirmedMode() const
        {
            return !Conflicted && ModeConfidence >= CodeEvidenceConfidence::Corroborated &&
                   (Mode == CodeMode::Arm64 || Mode == CodeMode::Arm32 || Mode == CodeMode::Thumb);
        }
    };

    // 仅用于诊断
    struct CodeEvidenceStats
    {
        size_t SectionSymbolTables = 0;
        size_t DynamicSymbolTables = 0;
        size_t SymbolsVisited = 0;
        size_t FunctionSymbols = 0;
        size_t MappingSymbols = 0;
        size_t ExidxEntries = 0;
        size_t ExidxCandidates = 0;
        size_t TrustedFunctionEntries = 0;
        size_t TrustedExidxEntries = 0;
        size_t UncorroboratedExidx = 0;
        size_t DataRanges = 0;
        size_t ConflictRanges = 0;
        size_t ReadFailures = 0;
        size_t BudgetExhaustions = 0;
        size_t PrologueCandidates = 0;
        size_t ModeProbeAmbiguities = 0;
        uint64_t MetadataBytesRead = 0;
        uint64_t MetadataByteBudget = 0;
        uint64_t SymbolBudget = 0;
        uint64_t ExidxEntryBudget = 0;
        uint64_t HashWordsVisited = 0;
        uint64_t HashWordBudget = 0;
        uint64_t PrologueBytesRead = 0;
        uint64_t PrologueByteBudget = 0;
        uint64_t ExecutableBytes = 0;
        uint64_t KnownModeBytes = 0;
        uint64_t DataBytes = 0;
        uint64_t ConflictBytes = 0;
        uint64_t UnknownModeBytes = 0;
    };

    struct CodeRangeSet
    {
        std::vector<CodeRange> Ranges;
        bool Precise = false;
        std::string Source;
        size_t UnknownModeRanges = 0;
        std::vector<CodeEntryEvidence> Entries;
        CodeEvidenceStats Stats;
        bool Complete = true;
        std::vector<std::string> Diagnostics;
    };

    // 从 ELF 的程序头与符号信息恢复代码范围与执行模式
    // 只读取已映射的必要元数据，不做异常栈展开
    [[nodiscard]] CodeRangeSet RecoverCodeRanges(const MemoryView &memory, const module::ModuleImage &module,
                                                 std::string &error);
} // namespace nextdumper::analysis
