#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "nextdumper/analysis/Contract.hpp"
#include "nextdumper/analysis/ContractValidator.hpp"

namespace nextdumper::analysis
{
    enum class AnalysisStatus : uint8_t
    {
        Failed,
        Unsupported,
        Partial,
        Observed,
        Validated,
        Complete,
        Ambiguous,
    };

    enum class DiagnosticSeverity : uint8_t
    {
        Debug,
        Info,
        Warning,
        Error,
    };

    struct Diagnostic
    {
        DiagnosticSeverity Severity = DiagnosticSeverity::Info;
        std::string Code;
        std::string Message;
    };

    struct AnalysisCoverage
    {
        size_t ModuleSegments = 0;
        size_t ExecutableSegments = 0;
        uint64_t ExecutableBytes = 0;
        uint64_t CodeScanFetchedBytes = 0;
        uint64_t CodeScanDecodedBytes = 0;
        uint64_t DataScanPlannedBytes = 0;
        uint64_t DataScanReadBytes = 0;
        uint64_t NameScanPlannedBytes = 0;
        uint64_t NameScanReadBytes = 0;
        uint64_t FunctionCount = 0;
        uint64_t ScannedInstructions = 0;
        bool CodeScanComplete = false;
        size_t DecodedRanges = 0;
        size_t UnknownModeRanges = 0;
        bool ObjectScanComplete = false;
        bool ObjectArrayScanComplete = false;
        bool NameScanComplete = false;
        bool Complete = false;
    };

    struct AnalysisResult
    {
        AnalysisStatus Status = AnalysisStatus::Failed;
        AnalysisStatus NameStatus = AnalysisStatus::Unsupported;
        AnalysisStatus ObjectStatus = AnalysisStatus::Unsupported;
        AnalysisStatus UObjectStatus = AnalysisStatus::Unsupported;
        std::string Reason;
        std::vector<NameStoreContract> NameStores;
        std::vector<ObjectArrayContract> ObjectArrays;
        std::vector<UObjectLayoutContract> UObjectLayouts;
        std::vector<NameValidation> NameValidations;
        AnalysisCoverage Coverage;
        std::vector<Diagnostic> Diagnostics;
        bool AddressSpaceChanged = false;
    };

    [[nodiscard]] const char *AnalysisStatusName(AnalysisStatus status);
    [[nodiscard]] const char *DiagnosticSeverityName(DiagnosticSeverity severity);
} // namespace nextdumper::analysis
