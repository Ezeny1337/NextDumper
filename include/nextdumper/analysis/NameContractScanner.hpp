#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "nextdumper/analysis/CodeRanges.hpp"
#include "nextdumper/analysis/Contract.hpp"
#include "nextdumper/analysis/FunctionIndex.hpp"
#include "nextdumper/analysis/ImageModel.hpp"
#include "nextdumper/analysis/InstructionDecoder.hpp"

namespace nextdumper::analysis
{
    struct NameContractScanOptions
    {
        uint64_t MaxInstructions = 200'000'000;
        size_t MaxContracts = 16;
        size_t MaxRootHints = 256;
        size_t MaxAccessorSummaries = 4096;
        size_t MaxAccessorInstructions = 32;
        size_t MaxInterproceduralWitnesses = 4096;
        size_t MaxInterproceduralInstructions = 64;
    };

    struct NameContractRecognitionStats
    {
        uint64_t BaseInstructions = 0;
        uint64_t LiteralSlots = 0;
        uint64_t BlockSlots = 0;
        uint64_t EntryAddresses = 0;
        uint64_t EntrySplitMismatches = 0;
        uint64_t HeaderLoads = 0;
        uint64_t RecordAttempts = 0;
        uint64_t RecordsWithoutHeader = 0;
        uint64_t RejectedBlocksOffset = 0;
        uint64_t RejectedBlocksBit = 0;
        uint64_t RejectedStride = 0;
        uint64_t RejectedHeaderOffset = 0;
        uint64_t RejectedStringOffset = 0;
        uint64_t RejectedLengthShift = 0;
        uint64_t RejectedIdMask = 0;
        uint64_t IncompleteRecords = 0;
        uint64_t ContractLimitHits = 0;

        // 数组族（无长度头的间接数组）识别链的独立计数
        uint64_t ArrayChunkShifts = 0;
        uint64_t ArrayChunkSlots = 0;
        uint64_t ArrayEntrySlots = 0;
        uint64_t ArrayEntryLoads = 0;
        uint64_t ArrayIndexLoads = 0;
        uint64_t ArrayTextBases = 0;
        uint64_t ArrayRecordAttempts = 0;
        uint64_t ArrayRecordsWithoutIndex = 0;
        uint64_t ArrayRecordsWithoutText = 0;
        uint64_t RejectedArrayChunksOffset = 0;
        uint64_t RejectedArrayChunkShift = 0;
        uint64_t RejectedArrayEntryStride = 0;
        uint64_t RejectedArrayIndexOffset = 0;
        uint64_t RejectedArrayStringOffset = 0;
        uint64_t RejectedIndexOrigins = 0;
        uint64_t RootHintAttempts = 0;
        uint64_t RootHintsRejected = 0;
        uint64_t RootHintLimitHits = 0;
        uint64_t AccessorSummaries = 0;
        uint64_t AccessorInstructions = 0;
        uint64_t AccessorLimitHits = 0;
        uint64_t UntrustedAccessorEntries = 0;
        uint64_t UntrustedContractEntries = 0;
        uint64_t BlockIndexRoles = 0;
        uint64_t EntryIndexRoles = 0;
        uint64_t BlockPointerLoads = 0;
        uint64_t EntryCombineCandidates = 0;
        uint64_t EntryCombineShiftRejected = 0;
        uint64_t EntryCombineBlockBitsRejected = 0;
        uint64_t EntryCombineOriginMismatch = 0;
        uint64_t EntryCombineMaskInvalid = 0;
        uint64_t BlockSlotLoadAttempts = 0;
        uint64_t GlobalBaseLoadAttempts = 0;
        uint64_t GlobalBasePointerLoads = 0;
        uint64_t GlobalBaseOtherLoads = 0;
        uint64_t EntryLoadAttempts = 0;
        uint64_t UnindexedBlockPointerCombinations = 0;
        uint64_t ConditionalChainWritesInvalidated = 0;
        uint64_t TrackedRoleOverwrites = 0;
        uint64_t Arm32PredicatedInstructionsProcessed = 0;
        uint64_t Arm32PredicatedControlStops = 0;
        uint64_t Thumb32PushDecoded = 0;
        uint64_t Thumb32PushNotDecoded = 0;
        uint64_t InterproceduralWitnessAttempts = 0;
        uint64_t InterproceduralWitnessScans = 0;
        uint64_t InterproceduralWitnessLimitHits = 0;
        uint64_t InterproceduralWitnessInstructions = 0;
        uint64_t InterproceduralWitnessPaths = 0;
        uint64_t InterproceduralWitnessBranchEdges = 0;
        uint64_t InterproceduralWitnessCallsSeen = 0;
        uint64_t InterproceduralWitnessCallsUnSummarized = 0;
        uint64_t InterproceduralWitnessIncompleteScans = 0;
        uint64_t InterproceduralWitnessCompleteContracts = 0;
        std::map<std::string, uint64_t> RoleCombinations;
        std::map<std::string, uint64_t> RoleTransitions;
        std::map<std::string, uint64_t> RoleCombineRejections;
        std::map<std::string, uint64_t> LoadBaseRoles;
        std::map<std::string, uint64_t> BlockSlotLoadResults;
        std::map<std::string, uint64_t> EntryLoadResults;
        std::map<std::string, uint64_t> AccessorResults;
    };

    struct NameContractDiagnosticTrace
    {
        uint64_t Stage = 0;
        uint64_t Score = 0;
        std::string Summary;
        std::vector<std::string> Steps;
    };

    struct NameContractScanResult
    {
        std::vector<NameStoreContract> Contracts;
        std::vector<uintptr_t> RootHints;
        std::vector<std::string> InterproceduralWitnessDiagnostics;
        NameContractRecognitionStats Recognition;
        std::map<std::string, uint64_t> BasicBlockStopReasons;
        std::vector<std::string> BasicBlockStopSamples;
        std::vector<NameContractDiagnosticTrace> DiagnosticTraces;
        uint64_t Instructions = 0;
        uint64_t FunctionStarts = 0;
        uint64_t FetchedBytes = 0;
        uint64_t DecodedBytes = 0;
        uint64_t SkippedPrefixBytes = 0;
        size_t DecodedRanges = 0;
        size_t UnknownModeRanges = 0;
        size_t DataRanges = 0;
        size_t ConflictingModeRanges = 0;
        size_t UntrustedEntries = 0;
        uint64_t UnknownModeBytes = 0;
        uint64_t DataBytes = 0;
        uint64_t UntrustedEntryBytes = 0;
        uint64_t EntryBoundaryResets = 0;
        uint64_t ControlFlowPaths = 0;
        uint64_t ControlFlowPathLimitHits = 0;
        uint64_t InterproceduralWitnessDiagnosticsOmitted = 0;
        uint64_t RecoveredAfterDecodeFailures = 0;
        uint64_t BasicBlockStops = 0;
        uint64_t UnvisitedEntryBytes = 0;
        bool RangeEvidenceComplete = false;
        bool FunctionEvidenceComplete = false;
        bool FunctionIndexMissing = false;
        size_t UnreadableSegments = 0;
        size_t SegmentsWithoutFunctionStart = 0;
        size_t ReadTruncatedSegments = 0;
        size_t DecodeTruncatedSegments = 0;
        size_t ExtentTruncatedSegments = 0;
        bool BudgetExhausted = false;
        bool ControlFlowIncomplete = false;
        std::string Error;

        [[nodiscard]] bool IsComplete() const
        {
            return Error.empty() && !BudgetExhausted && !ControlFlowIncomplete &&
                   RangeEvidenceComplete && FunctionEvidenceComplete &&
                   Recognition.InterproceduralWitnessLimitHits == 0 &&
                   DecodedBytes != 0 && UnknownModeRanges == 0 && ConflictingModeRanges == 0 &&
                   UntrustedEntries == 0 && UnvisitedEntryBytes == 0 && UnreadableSegments == 0 &&
                   SegmentsWithoutFunctionStart == 0 && ReadTruncatedSegments == 0 &&
                   DecodeTruncatedSegments == 0 && ExtentTruncatedSegments == 0 && Recognition.ContractLimitHits == 0;
        }

        [[nodiscard]] bool RootHintsComplete() const
        {
            return Recognition.RootHintLimitHits == 0 && Recognition.AccessorLimitHits == 0;
        }
    };

    [[nodiscard]] NameContractScanResult ScanNameContracts(const ImageModel &image,
                                                           const FunctionIndex &functions,
                                                           const CodeRangeSet &ranges,
                                                           const NameContractScanOptions &options = {});
} // namespace nextdumper::analysis
