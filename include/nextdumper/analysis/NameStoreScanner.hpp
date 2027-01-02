#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "nextdumper/analysis/ContractValidator.hpp"
#include "nextdumper/analysis/ImageModel.hpp"

namespace nextdumper::analysis
{
    struct NameStoreScanOptions
    {
        uint64_t MaxScanBytes = 128ull * 1024 * 1024;
        uint64_t MaxReadOperations = 4'000'000;
        uint64_t MaxReadBytes = 256ull * 1024 * 1024;
        size_t MaxPointerRoots = 1048576;
        size_t MaxCandidates = 128;
        size_t MaxContracts = 16;
        size_t RootWindowBytes = 128;
        size_t MaxEvidence = 8;
        size_t MaxReferencePaths = 8;
        size_t MaxCachedAnchors = 262144;
        size_t MaxGeometryBlocks = 8192;
        size_t MaxCodeEvidence = 32;
    };

    struct NameRootEvidence
    {
        uintptr_t Reference = 0;
        uintptr_t Table = 0;
        uintptr_t FirstBlock = 0;
        NameStoreFamily Family = NameStoreFamily::Pool;
        std::string Outcome;
    };

    struct NameStoreScanResult
    {
        std::vector<NameStoreContract> Contracts;
        std::vector<NameValidation> Validations;
        std::vector<NameRootEvidence> Roots;
        uint64_t PlannedBytes = 0;
        uint64_t ScannedBytes = 0;
        uint64_t ScanReadFailures = 0;
        uint64_t CandidateReadFailures = 0;
        uint64_t ReadOperations = 0;
        uint64_t ReadBytes = 0;
        uint64_t PointerRoots = 0;
        uint64_t Tables = 0;
        uint64_t Candidates = 0;
        uint64_t ValidatedCandidates = 0;
        uint64_t UnresolvedArrays = 0;
        uint64_t UnresolvedPools = 0;
        uint64_t ProbeReadFailures = 0;
        uint64_t RootWindowReadFailures = 0;
        uint64_t ReferenceReadFailures = 0;
        uint64_t ReferencePaths = 0;
        uint64_t DiscardedReferences = 0;
        uint64_t RejectedCandidates = 0;
        uint64_t RejectedPoolAliases = 0;
        uint64_t StrongPoolPrefixes = 0;
        uint64_t StrongArrayPrefixes = 0;
        uint64_t CodePoolShapes = 0;
        uint64_t CodePoolShapesRootUnresolved = 0;
        uint64_t CodePoolTableJoinMatches = 0;
        uint64_t CodePoolTableJoinMismatches = 0;
        uint64_t CodePoolTableShapeJoinMatches = 0;
        uint64_t CodePoolShapeShadowedGenericCandidates = 0;
        uint64_t CodePoolShapeDuplicateCandidates = 0;
        bool Cancelled = false;
        bool BudgetExhausted = false;
        bool ResourceLimitReached = false;
        bool ValidationIncomplete = false;
        bool ContractsAmbiguous = false;
        bool AddressSpaceChanged = false;
        std::string Error;
        bool ProvisionalPoolWitnessRequired = false;

        [[nodiscard]] bool IsCompleteWithoutProvisionalPoolWitnesses() const
        {
            return Error.empty() && ScannedBytes == PlannedBytes && ScanReadFailures == 0 &&
                   CandidateReadFailures == 0 && !BudgetExhausted && !ResourceLimitReached &&
                   !ValidationIncomplete && !AddressSpaceChanged && !Cancelled;
        }

        [[nodiscard]] bool IsComplete() const
        {
            return IsCompleteWithoutProvisionalPoolWitnesses() && !ProvisionalPoolWitnessRequired;
        }
    };

    [[nodiscard]] NameStoreScanResult ScanNameStores(const ImageModel &image,
                                                     std::span<const NameStoreContract> codeContracts,
                                                     std::span<const uintptr_t> rootHints = {},
                                                     const NameStoreScanOptions &options = {});
} // namespace nextdumper::analysis
