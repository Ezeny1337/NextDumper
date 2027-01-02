#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <tuple>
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
        std::vector<NamePoolNarrowPrefixWitness> KnownNarrowPrefix;
        std::vector<EvidenceStep> Evidence;
        bool FreshConfirmed = false;
        bool IndexOnly = false;
    };

    enum class NamePoolWitnessRejectGate : uint32_t
    {
        ResolvedCoverage = 1u << 0,
        UniqueNames = 1u << 1,
        BlockCoverage = 1u << 2,
        NarrowEntries = 1u << 3,
        WideEntries = 1u << 4,
        // 对象 known-name 命中或窄前缀唯一确定了宽度 mask
        IndependentAnchor = 1u << 5,
        InternalIndexAlias = 1u << 6,
        SupplementalNameContradiction = 1u << 7,
    };

    enum class NamePoolWitnessFreshFailure : uint8_t
    {
        None,
        GenerationChanged,
        RootRead,
        RootMismatch,
        CountRead,
        CountMismatch,
        ChunkIndex,
        ChunkPointer,
        Address,
        ObjectIdentity,
        InternalIndex,
        Vtable,
        Function,
        NameId,
        NameResolve,
        ReadBudget,
    };

    struct NamePoolWitnessNameSample
    {
        int32_t ObjectIndex = -1;
        int32_t RawNameIndex = -1;
        uint32_t Block = 0;
        bool Wide = false;
        std::string Text;
    };

    struct NamePoolWitnessNearMiss
    {
        size_t ContractIndex = 0;
        uintptr_t Root = 0;
        uintptr_t ObjectRoot = 0;
        int32_t EntryStride = 0;
        int32_t EntryHeaderOffset = -1;
        int32_t EntryStringOffset = -1;
        int32_t EntryLengthShift = 0;
        int32_t BlocksBit = -1;
        uint16_t WideMask = 0;
        uint8_t DecoderFamily = 0;
        uint32_t DecoderKey = 0;
        int32_t UObjectNameOffset = -1;
        uint32_t ObjectsTested = 0;
        uint32_t NameFieldReadFailures = 0;
        uint32_t InvalidNameIds = 0;
        uint32_t NameIdResolveFailures = 0;
        uint32_t ResolveBlockOrBoundaryFailures = 0;
        uint32_t ResolveBlockPointerFailures = 0;
        uint32_t ResolveEntryAddressFailures = 0;
        uint32_t ResolveHeaderReadFailures = 0;
        uint32_t ResolveEntryBoundsFailures = 0;
        uint32_t ResolveTextAddressFailures = 0;
        uint32_t ResolveTextReadOrDecodeFailures = 0;
        uint32_t ResolveWideTextValidationFailures = 0;
        uint32_t ResolveNarrowTextValidationFailures = 0;
        uint32_t NamesResolved = 0;
        uint32_t UniqueNames = 0;
        uint32_t MinimumUniqueNames = 0;
        uint32_t BlocksWitnessed = 0;
        uint32_t NarrowEntries = 0;
        uint32_t WideEntries = 0;
        uint32_t SampledObjects = 0;
        uint32_t SampledUniqueNames = 0;
        uint32_t SampledBlocks = 0;
        uint32_t SampledNarrowEntries = 0;
        uint32_t SampledWideEntries = 0;
        uint32_t KnownNames = 0;
        std::string KnownNamesPreview;
        uint32_t InternalIndexAliases = 0;
        uint32_t InternalIndexAliasLimit = 0;
        uint32_t RejectGateMask = 0;
        uint32_t NarrowPrefixHeadersTested = 0;
        uint32_t NarrowPrefixHeadersCompatible = 0;
        bool WideMaskUniquelyAnchoredByPrefix = false;
        std::vector<NamePoolWitnessNameSample> NameSamples;
        bool FreshConfirmationAttempted = false;
        bool FreshConfirmed = false;
        NamePoolWitnessFreshFailure FreshFailure = NamePoolWitnessFreshFailure::None;
    };

    struct NamePoolWitnessOffsetSummary
    {
        size_t ContractIndex = 0;
        uintptr_t Root = 0;
        uintptr_t ObjectRoot = 0;
        int32_t UObjectNameOffset = -1;
        uint64_t CombinationsTested = 0;
        uint64_t CombinationsWithAnyResolvedName = 0;
        uint64_t CombinationsFullyResolved = 0;
        uint32_t MaximumResolvedNames = 0;
        uint32_t MaximumUniqueNames = 0;
        uint32_t MaximumBlocksWitnessed = 0;
        uint32_t MaximumNarrowEntries = 0;
        uint32_t MaximumWideEntries = 0;
        uint32_t MaximumKnownNames = 0;
        NamePoolWitnessNearMiss BestCandidate;
        bool HasBestCandidate = false;
    };

    enum class NamePoolWideSearchStop : uint8_t
    {
        EnoughWideEntries,
        ObjectStoreExhausted,
        ObjectBudget,
        ReadBudget,
        GlobalReadBudget,
        GenerationChanged,
        SnapshotUnconfirmed,
        NameContradiction,
        SearchBudget,
    };

    struct NamePoolWideSearchDiagnostics
    {
        size_t ContractIndex = 0;
        uintptr_t Root = 0;
        uintptr_t ObjectRoot = 0;
        int32_t UObjectNameOffset = -1;
        NamePoolFields Fields;
        uint32_t OriginalObjects = 0;
        uint32_t ObjectCount = 0;
        uint64_t ObjectBudget = 0;
        uint64_t ReadBudget = 0;
        uint64_t TotalObjectBudget = 0;
        uint64_t TotalReadBudget = 0;
        size_t SearchBudget = 0;
        uint64_t SlotsScanned = 0;
        uint64_t ObjectsChecked = 0;
        uint64_t EmptySlots = 0;
        uint64_t OriginalObjectsSkipped = 0;
        uint64_t RejectedObjects = 0;
        // 探索性读取失败只表示该候选证据未知，不进入全局必读失败状态
        uint64_t UnknownReads = 0;
        uint64_t ReadFailures = 0;
        uint64_t NamesResolved = 0;
        uint64_t ReadOperations = 0;
        uint64_t UnsupportedEntries = 0;
        uint32_t WideEntriesBefore = 0;
        uint32_t WideEntriesAfter = 0;
        int32_t ContradictingObjectIndex = -1;
        int32_t ContradictingNameIndex = -1;
        std::string ContradictionReason;
        bool SnapshotChanged = false;
        NamePoolWideSearchStop Stop = NamePoolWideSearchStop::SearchBudget;
        std::vector<NamePoolObjectWitness> AddedObjects;
    };

    struct NamePoolWitnessDiagnostics
    {
        // 聚合计数按 helper invocation 累加；Reject* 为并列失败项，同一组合可命中多个。
        uint64_t SearchInvocations = 0;
        uint64_t SearchesStarted = 0;
        uint64_t InvocationsWithoutEligiblePool = 0;
        uint64_t ProvisionalPoolValidationsSeen = 0;
        uint64_t PoolValidationsWithoutDecoder = 0;
        uint64_t PoolValidationsWithoutUsableRoot = 0;
        uint64_t PoolValidationsWithoutBlocksAddress = 0;
        uint64_t EligiblePoolContracts = 0;
        uint64_t PoolContractsWithoutBlocks = 0;
        uint64_t PoolContractsWithInvalidObservationShape = 0;
        uint64_t PoolContractsWithoutBoundary = 0;
        uint64_t PoolContractsWithoutValidStride = 0;
        uint64_t PoolStridesRejectedByKnownNarrowPrefix = 0;
        uint64_t PoolContractsWithoutPrefixCompatibleStride = 0;
        uint64_t PoolContractsWithoutPrefixCompatibleWideMask = 0;
        uint64_t IncompleteFieldShapes = 0;
        uint64_t InsufficientObjectSamples = 0;
        uint64_t OffsetsSkippedForInternalIndex = 0;
        uint64_t CandidateBudgetExhaustions = 0;
        uint64_t WideMasksRejectedByKnownNarrowPrefix = 0;
        uint64_t WideMasksCompatibleWithKnownNarrowPrefix = 0;
        uint64_t CandidateCombinationsTested = 0;
        uint64_t CandidateCombinationsRejected = 0;
        uint64_t CandidatesPassedEvidenceGates = 0;
        uint64_t NameFieldReadFailures = 0;
        uint64_t InvalidNameIds = 0;
        uint64_t NameIdResolveFailures = 0;
        uint64_t ResolveBlockOrBoundaryFailures = 0;
        uint64_t ResolveBlockPointerFailures = 0;
        uint64_t ResolveEntryAddressFailures = 0;
        uint64_t ResolveHeaderReadFailures = 0;
        uint64_t ResolveEntryBoundsFailures = 0;
        uint64_t ResolveTextAddressFailures = 0;
        uint64_t ResolveTextReadOrDecodeFailures = 0;
        uint64_t ResolveWideTextValidationFailures = 0;
        uint64_t ResolveNarrowTextValidationFailures = 0;
        uint64_t RejectResolvedCoverage = 0;
        uint64_t RejectUniqueNames = 0;
        uint64_t RejectBlockCoverage = 0;
        uint64_t RejectNarrowEntries = 0;
        uint64_t RejectWideEntries = 0;
        uint64_t RejectIndependentAnchor = 0;
        uint64_t RejectInternalIndexAlias = 0;
        uint64_t RejectSupplementalNameContradiction = 0;
        uint64_t FreshConfirmationAttempts = 0;
        uint64_t FreshConfirmationFailures = 0;
        uint64_t FreshConfirmationReadBudgetAborts = 0;
        std::array<uint64_t, static_cast<size_t>(NamePoolWitnessFreshFailure::ReadBudget) + 1>
            FreshFailureCounts{};
        uint64_t SearchReadBudgetAborts = 0;
        uint64_t SearchGenerationChanges = 0;
        uint64_t WitnessConstructionFailures = 0;
        uint64_t UObjectNameConflicts = 0;
        uint64_t ValidationLookupMisses = 0;
        uint64_t MultipleWitnessCalibrations = 0;
        uint64_t WitnessesAccepted = 0;
        uint64_t IndexOnlyWitnessesAccepted = 0;
        uint64_t WideSearchEligibleCandidates = 0;
        uint64_t WideSearchCandidatesSkipped = 0;
        uint64_t WideSearchSlotsScanned = 0;
        uint64_t WideSearchReadOperations = 0;
        std::vector<NamePoolWideSearchDiagnostics> WideSearches;
        std::vector<NamePoolWitnessNearMiss> NearMisses;
        std::vector<NamePoolWitnessOffsetSummary> NameOffsets;
        std::map<std::tuple<size_t, uintptr_t, uintptr_t, int32_t>, size_t> NameOffsetSummaryIndices;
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
        size_t CalibrationsSkippedForProvisionalPool = 0;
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
