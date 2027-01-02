#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "nextdumper/analysis/Contract.hpp"
#include "nextdumper/analysis/MemoryView.hpp"
#include "nextdumper/decoding/NameTextCodec.hpp"

namespace nextdumper::analysis
{
    using decoding::NameTextCodec;
    using decoding::NameTextFamily;
    using decoding::NameTextFamilyName;

    struct NamePoolNarrowPrefixWitness
    {
        // offset 相对首 block，header 是捕获时的原始 16 位值
        uint64_t EntryOffset = 0;
        uint16_t Header = 0;
        // 通过已选 decoder 解析的窄文本
        std::string Text;
    };

    inline constexpr size_t kNamePoolNarrowPrefixWitnessCount = 8;

    struct NamePoolObjectWitness
    {
        uintptr_t Object = 0;
        uintptr_t Item = 0;
        uintptr_t NameAddress = 0;
        uintptr_t Entry = 0;
        int32_t ObjectIndex = -1;
        int32_t InternalIndexOffset = -1;
        int32_t RawNameIndex = -1;
        uint32_t Block = 0;
        bool Wide = false;
        std::string Text;
    };

    struct NameValidationOptions
    {
        std::vector<uintptr_t> RootHints;
        size_t MaxSampledBlocks = 64;
        size_t SamplesPerBlock = 4;
        // 数组族按物理槽顺序抽样的条目上限（含首块与其余块）
        size_t MaxSampledEntries = 64;
        uint64_t MaxReadOperations = 1'000'000;
        uint64_t MaxReadBytes = 64ull * 1024 * 1024;
        size_t MaxRootCandidates = 256;
        // 验证池族发布区间的块指针预算，与可寻址块数分别约束
        size_t MaxPublishedBlocks = 8192;
        std::vector<NamePoolObjectWitness> PoolObjectWitnesses;
        uint32_t PoolObjectsTested = 0;
        int32_t PoolUObjectNameOffset = -1;
        int32_t PoolInternalIndexOffset = -1;
        // 最终确认时 fresh 复核候选宽度 mask 的窄 known-prefix 证据
        std::vector<NamePoolNarrowPrefixWitness> PoolNarrowPrefixWitnesses;
    };

    enum class ProvisionalPoolCaptureStatus : uint8_t
    {
        NotAttempted,
        CandidateIncomplete,
        NoBlockSnapshot,
        BlockSlotAddressInvalid,
        BlockPointerReadFailed,
        BlockPointerMismatch,
        BoundaryAddressInvalid,
        BoundaryReadFailed,
        BoundaryMismatch,
        ReadBudgetExhausted,
        CapturedWithoutBoundary,
        AddressSpaceChanged,
        Captured,
    };

    struct NameValidation
    {
        size_t ContractIndex = 0;
        uintptr_t Root = 0;
        NameStoreFamily Family = NameStoreFamily::Pool;
        bool RootUsable = false;
        bool LayoutConsistent = false;
        // rootless code shape 仅可启动 index-only witness 搜索
        bool CodeDataTableShapeWitness = false;
        std::string LayoutDetail;
        // 池族：块表指针与首块；数组族：chunk 表指针与首块（槽数组）
        uintptr_t BlocksAddress = 0;
        uintptr_t Block0 = 0;
        // 池族发布边界
        bool BoundaryReadable = false;
        uint32_t CurrentBlock = 0;
        uint32_t ByteCursor = 0;
        int32_t CurrentBlockOffset = -1;
        int32_t ByteCursorOffset = -1;
        uint32_t BlockSize = 0;
        // 池族仅计已验证的发布区间；数组族仅计实际采样到的 chunk
        uint32_t AllocatedBlocks = 0;
        std::string BoundaryDetail;
        size_t KnownMatched = 0;
        size_t KnownPlausible = 0;
        size_t KnownWalked = 0;
        std::string KnownNamesPreview;
        std::optional<NameTextCodec> Decoder;
        bool DecoderValidated = false;
        size_t Block0Samples = 0;
        size_t Block0Valid = 0;
        size_t HighBlockSamples = 0;
        size_t HighBlockValid = 0;
        size_t NarrowSamples = 0;
        size_t WideSamples = 0;
        // 数组族：条目自身 Index 是否指向它所在的物理槽
        size_t ElementIndexTested = 0;
        size_t ElementIndexMatched = 0;
        size_t AttemptedRoots = 0;
        bool RootAmbiguous = false;
        bool EvidenceComplete = false;
        bool AddressSpaceChanged = false;
        bool SnapshotChanged = false;
        bool ReadBudgetExhausted = false;
        bool RequiredReadFailed = false;
        bool ResourceLimitReached = false;
        uint64_t ReadOperations = 0;
        uint64_t ReadBytes = 0;
        uint64_t ReadFailures = 0;
        std::string Failure;
        std::string FailureDetail;
        std::string FirstEntryHex;
        ProvisionalPoolCaptureStatus ProvisionalCaptureStatus = ProvisionalPoolCaptureStatus::NotAttempted;
        bool ProvisionalCaptureAddressSpaceChanged = false;
        // provisional 快照只供独立 witness 搜索，不具备 binding 资格
        struct PoolObservation
        {
            NamePoolFields Fields;
            std::vector<int32_t> EntryStrides;
            std::vector<uintptr_t> Blocks;
            // 首块已复核为窄文本的固定前缀，用其原始 header 位排除宽度候选
            std::vector<NamePoolNarrowPrefixWitness> KnownNarrowPrefix;
            bool BoundaryReadable = false;
            uint32_t CurrentBlock = 0;
            uint32_t ByteCursor = 0;
            int32_t CurrentBlockOffset = -1;
            int32_t ByteCursorOffset = -1;
        };
        std::optional<PoolObservation> ProvisionalPool;

        [[nodiscard]] bool IsValidated() const
        {
            return RootUsable && LayoutConsistent && DecoderValidated && EvidenceComplete &&
                   !RootAmbiguous && !AddressSpaceChanged && !SnapshotChanged && !ReadBudgetExhausted &&
                   !RequiredReadFailed && !ResourceLimitReached;
        }

        [[nodiscard]] bool IsBindable() const
        {
            return IsValidated() && (Family == NameStoreFamily::Array || BoundaryReadable);
        }
    };

    [[nodiscard]] NameValidation ValidateNameStoreAt(const MemoryView &memory,
                                                     const NameStoreContract &contract,
                                                     uintptr_t root,
                                                     size_t contractIndex,
                                                     const NameValidationOptions &options = {});

    [[nodiscard]] NameValidation ValidateNameStore(const MemoryView &memory,
                                                   const NameStoreContract &contract,
                                                   size_t contractIndex,
                                                   const NameValidationOptions &options = {});
} // namespace nextdumper::analysis
