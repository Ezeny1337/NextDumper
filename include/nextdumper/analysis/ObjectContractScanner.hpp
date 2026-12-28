#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "nextdumper/analysis/Contract.hpp"
#include "nextdumper/analysis/ContractValidator.hpp"
#include "nextdumper/analysis/ImageModel.hpp"
#include "nextdumper/decoding/NameTextCodec.hpp"

namespace nextdumper::analysis
{
    using decoding::NameTextCodec;

    struct ObjectContractScanOptions
    {
        uint64_t MaxScanBytes = 128ull * 1024 * 1024;
        size_t MaxCandidates = 16;
        size_t MaxSamples = 32;
        size_t MaxSeeds = 8;
        // 仅限制通过存储形态预筛选的唯一根，避免地址顺序截断真实对象存储
        size_t MaxSeedRoots = 1048576;
        size_t MaxHeaderCandidates = 64;
        size_t MaxStores = 128;
        size_t MaxStorageMappings = 64;
        size_t MaxHeaderWindows = 16384;
        size_t MaxRootReferences = 1048576;
        uint64_t MaxReadOperations = 16000000;
        uint64_t MaxHeaderSteps = 8000000;
        uint64_t MaxFullScanBytes = 128ull * 1024 * 1024;
        uint64_t MaxFullScanObjectChecks = 16ull * 65536;
        // 有界证据上限：只记录前 N 个 store 与每个 store 前 N 个 header
        size_t MaxStoreEvidence = 8;
        size_t MaxHeaderEvidencePerStore = 8;
        size_t MaxStructuralFieldReads = 1'000'000;
        size_t MaxOuterDepth = 32;
        size_t MaxClassDepth = 8;
        size_t PrefixItems = 32;
        // 限制每个候选的块指针探测
        size_t MaxChunkPointers = 64;
        // 限制 provisional NamePool 布局与 UObject Name offset 的组合数
        size_t MaxNamePoolWitnessCandidates = 32768;
    };

    // 对象名关联证据只用于提升 NamePool 布局，不直接构成 UObject binding
    struct NamePoolWitness
    {
        size_t ContractIndex = 0;
        uintptr_t Root = 0;
        uintptr_t ObjectRoot = 0;
        uintptr_t StorageRoot = 0;
        NamePoolFields Fields;
        NameTextCodec Decoder;
        int32_t UObjectNameOffset = -1;
        int32_t InternalIndexOffset = -1;
        uint32_t ObjectsTested = 0;
        uint32_t NamesResolved = 0;
        uint32_t UniqueNames = 0;
        uint32_t BlocksWitnessed = 0;
        uint32_t NarrowEntries = 0;
        uint32_t WideEntries = 0;
        std::vector<NamePoolObjectWitness> Objects;
        std::vector<EvidenceStep> Evidence;
        bool FreshConfirmed = false;
    };

    struct NamePoolWitnessDiagnostics
    {
        uint64_t SearchesStarted = 0;
        uint64_t EligiblePoolContracts = 0;
        uint64_t CandidateCombinationsTested = 0;
        uint64_t RejectResolvedCoverage = 0;
        uint64_t RejectUniqueNames = 0;
        uint64_t RejectBlockCoverage = 0;
        uint64_t RejectNarrowEntries = 0;
        uint64_t RejectWideEntries = 0;
        uint64_t RejectKnownNames = 0;
        uint64_t RejectInternalIndexAlias = 0;
        uint64_t FreshConfirmationFailures = 0;
        uint64_t WitnessesAccepted = 0;
    };

    struct ObjectOuterCandidateEvidence
    {
        int32_t Offset = -1;
        uint32_t Nulls = 0;
        uint32_t Hits = 0;
        uint32_t Targets = 0;
        uint32_t Terminated = 0;
        uint32_t Cycles = 0;
        uint32_t Contradictions = 0;
        uint32_t Unresolved = 0;
        uint32_t TypeWitnesses = 0;
        uintptr_t OwnerClass = 0;
        bool Shape = false;
        bool PackageLikeConfirmed = false;
        bool RelationContradicted = false;
    };

    struct ObjectSeedEvidence
    {
        uintptr_t Root = 0;
        uintptr_t Storage = 0;
        int32_t DeclaredCount = 0;
        int32_t CountOffset = -1;
        int32_t ItemStride = 0;
        int32_t ItemIndexOffset = -1;
        uint32_t PrefixValid = 0;
        uint32_t PrefixTested = 0;
        uint32_t SampleCount = 0;
        int32_t SampleMinIndex = -1;
        int32_t SampleMaxIndex = -1;
        uint64_t SampleValidTotal = 0;
        std::vector<ObjectOuterCandidateEvidence> OuterEvidence;
        bool Calibrated = false;
        int32_t NameOffset = -1;
        uint32_t NameHits = 0;
        uint32_t NameUnique = 0;
        int32_t IndexOffset = -1;
        uint32_t IndexHits = 0;
        int32_t ClassOffset = -1;
        uint32_t ClassHits = 0;
        uint32_t ClassUnique = 0;
        uint32_t ClassTargets = 0;
        uint32_t ClassMetaClasses = 0;
        uint32_t ClassCandidates = 0;
        int32_t OuterOffset = -1;
        uint32_t OuterHits = 0;
        uint32_t OuterUnique = 0;
        uint32_t OuterNamed = 0;
        uint32_t OuterTerminated = 0;
        uint32_t OuterCycles = 0;
        uint32_t OuterCycleRejections = 0;
        uint32_t OuterCandidates = 0;
        uint32_t ClassFixedPoints = 0;
        uint32_t ClassCycles = 0;
        uint32_t ClassCycleRejections = 0;
        uint32_t FieldDepthLimitHits = 0;
        uint64_t FieldReads = 0;
        uint32_t FieldReadFailures = 0;
        uint32_t FieldSnapshotChanges = 0;
        bool FieldBudgetExhausted = false;
        bool FieldSearchComplete = false;
        bool FieldEvidenceComplete = false;
        std::string CalibrationDetail;
        bool ChunkTable = false;
        int32_t ChunkCount = 0;
        int32_t ElementsPerChunk = 0;
        std::array<int32_t, 8> ChunkValid{};
        std::array<int32_t, 8> ChunkEmpty{};
        std::array<int32_t, 8> ChunkInvalid{};
        std::array<int32_t, 8> ChunkLastValid{};
        int32_t DerivedCount = 0;
        bool HeaderFound = false;
        uintptr_t HeaderRoot = 0;
        int32_t HeaderObjectsOffset = -1;
        int32_t HeaderCountOffset = -1;
        int32_t HeaderMaxChunksOffset = -1;
        int32_t HeaderNumChunksOffset = -1;
        int32_t HeaderMaxElementsOffset = -1;
        int32_t HeaderCount = 0;
        int32_t HeaderMaxElements = 0;
        int32_t HeaderChunks = 0;
    };

    enum class ObjectHeaderOutcome : uint8_t
    {
        Validated,
        DerivedExceedsCount,
        FullScanRejected,
        BudgetStarved,
        CountUnreadable,
        NotEvaluated,
        BoundaryChanged,
        CapacityContradicted,
        FieldIdentityUnproven,
        ReadIncomplete,
    };

    [[nodiscard]] const char *ObjectHeaderOutcomeName(ObjectHeaderOutcome outcome);

    struct ObjectHeaderEvidence
    {
        uintptr_t Base = 0;
        int32_t ObjectsOffset = -1;
        int32_t CountOffset = -1;
        int32_t Count = 0;
        int32_t CountAtGate = -1;
        int32_t MaxChunksOffset = -1;
        int32_t MaxChunks = 0;
        int32_t NumChunksOffset = -1;
        int32_t NumChunks = 0;
        int32_t MaxElementsOffset = -1;
        int32_t MaxElements = 0;
        int64_t Capacity = 0;
        uint64_t FullScanBytesLeft = 0;
        uint64_t FullScanObjectChecksLeft = 0;
        ObjectHeaderOutcome Outcome = ObjectHeaderOutcome::NotEvaluated;
    };

    struct ObjectFullScanEvidence
    {
        size_t MappingId = 0;
        int32_t ElementsPerChunk = 0;
        bool Reused = false;
        uint64_t RequestedBytes = 0;
        uint64_t ObjectChecks = 0;
        bool Scanned = false;
        int64_t Capacity = -1;
        int64_t PlannedCapacity = -1;
        bool Complete = false;
        uint64_t ReadFailures = 0;
        uint64_t Tested = 0;
        uint64_t Valid = 0;
        uint64_t Empty = 0;
        uint64_t Invalid = 0;
        uint64_t InvalidBetweenValid = 0;
        int32_t DerivedCount = 0;
        int32_t NonEmptyExtent = 0;
        bool GatesPassed = false;
        std::string GateFailure;
    };

    struct ObjectStoreEvidence
    {
        uintptr_t Root = 0;
        bool Fixed = false;
        uint64_t Order = 0;
        int32_t ItemStride = 0;
        int32_t ItemIndexOffset = -1;
        uint32_t PrefixValid = 0;
        uint32_t PrefixTested = 0;
        int32_t ChunkCount = 0;
        std::vector<uintptr_t> ChunkPointers;
        uint64_t ReferenceCount = 0;
        std::vector<uintptr_t> ReferenceSamples;
        uint64_t FullScanBytesAtStart = 0;
        uint64_t FullScanObjectChecksAtStart = 0;
        uint64_t FullScanCount = 0;
        uint64_t FullScanReuses = 0;
        size_t HeaderCount = 0;
        int32_t MaxHeaderCount = 0;
        std::vector<ObjectHeaderEvidence> Headers;
        std::vector<ObjectFullScanEvidence> FullScans;
        std::string Result;
    };

    struct ObjectContractScanResult
    {
        std::vector<ObjectArrayContract> Contracts;
        std::vector<UObjectLayoutContract> UObjectLayouts;
        std::vector<ObjectSeedEvidence> Seeds;
        std::vector<ObjectStoreEvidence> StoreEvidence;
        uint64_t PlannedBytes = 0;
        uint64_t ScannedBytes = 0;
        uint64_t ScanReadFailures = 0;
        uint64_t Candidates = 0;
        uint64_t DiscoveredRoots = 0;
        uint64_t StorageRoots = 0;
        uint64_t RootsSkipped = 0;
        uint64_t SeedRootsProbed = 0;
        uint64_t SeedCandidates = 0;
        uint64_t ChunkStores = 0;
        uint64_t FixedStores = 0;
        uint64_t ChunkNoStorage = 0;
        uint64_t ChunkLayoutUnresolved = 0;
        uint64_t ChunkPrefixFailed = 0;
        uint64_t FixedLayoutUnresolved = 0;
        uint64_t FixedPrefixFailed = 0;
        uint64_t HeaderCandidates = 0;
        uint64_t HeaderValidations = 0;
        uint64_t HeaderOverflowStores = 0;
        uint64_t FullScanBudgetHits = 0;
        uint64_t FullScanCount = 0;
        uint64_t FullScanRequestedBytes = 0;
        uint64_t FullScanObjectChecks = 0;
        uint64_t StorageMappings = 0;
        uint64_t HeaderWindows = 0;
        uint64_t RootReferences = 0;
        uint64_t ReadOperations = 0;
        bool ReadBudgetExhausted = false;
        bool ObjectArrayReadBudgetExhausted = false;
        bool ResourceLimitReached = false;
        uint64_t StructuralFieldReads = 0;
        bool StructuralBudgetExhausted = false;
        bool StructuralValidationIncomplete = false;
        size_t ContractsOmitted = 0;
        size_t SeedsOmitted = 0;
        uint64_t StoresUnlogged = 0;
        bool BudgetExhausted = false;
        bool SeedBudgetExhausted = false;
        bool ContractsAmbiguous = false;
        bool UObjectLayoutsAmbiguous = false;
        std::vector<NamePoolWitness> NamePoolWitnesses;
        NamePoolWitnessDiagnostics NamePoolWitnessStats;
        bool NamePoolWitnessSearchComplete = true;
        bool NamePoolWitnessAmbiguous = false;
        bool HeaderValidationIncomplete = false;
        bool AddressSpaceChanged = false;
        std::string Error;

        [[nodiscard]] bool IsObjectArrayComplete() const
        {
            return Error.empty() && ScannedBytes != 0 && ScannedBytes == PlannedBytes && ScanReadFailures == 0 &&
                   !BudgetExhausted && !SeedBudgetExhausted && !HeaderValidationIncomplete &&
                   HeaderOverflowStores == 0 && FullScanBudgetHits == 0 && ContractsOmitted == 0 &&
                   !AddressSpaceChanged && !ObjectArrayReadBudgetExhausted && !ResourceLimitReached;
        }

        [[nodiscard]] bool IsComplete() const
        {
            return IsObjectArrayComplete() && !ReadBudgetExhausted &&
                   !StructuralBudgetExhausted && !StructuralValidationIncomplete;
        }
    };

    [[nodiscard]] ObjectContractScanResult ScanObjectContracts(const ImageModel &image,
                                                               const NameStoreView &names,
                                                               const NameTextCodec &nameDecoder,
                                                               const ObjectContractScanOptions &options = {});

    [[nodiscard]] ObjectContractScanResult ScanObjectContracts(const ImageModel &image,
                                                               const NameStoreView &names,
                                                               const NameTextCodec &nameDecoder,
                                                               const ObjectContractScanOptions &options,
                                                               std::span<const NameValidation> nameValidations);
} // namespace nextdumper::analysis
