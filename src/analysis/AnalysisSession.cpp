#include "nextdumper/analysis/AnalysisSession.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "nextdumper/analysis/CodeRanges.hpp"
#include "nextdumper/analysis/CodeWindow.hpp"
#include "nextdumper/analysis/FunctionIndex.hpp"
#include "nextdumper/analysis/ImageModel.hpp"
#include "nextdumper/analysis/InstructionDecoder.hpp"
#include "nextdumper/analysis/NameContractScanner.hpp"
#include "nextdumper/analysis/NameStoreScanner.hpp"
#include "nextdumper/analysis/ObjectContractScanner.hpp"
#include "nextdumper/common/Hex.hpp"

namespace nextdumper::analysis
{
    namespace
    {
        const char *ContractStateName(ContractState state)
        {
            switch (state)
            {
            case ContractState::Observed:
                return "observed";
            case ContractState::Validated:
                return "validated";
            case ContractState::Unsupported:
                return "unsupported";
            case ContractState::Ambiguous:
                return "ambiguous";
            }
            return "observed";
        }

        const char *NameKeySourceName(NameTextFamily family)
        {
            switch (family)
            {
            case NameTextFamily::Identity:
                return "none";
            case NameTextFamily::ByteXor:
                return "constant";
            case NameTextFamily::LengthSchedule:
                return "length";
            }
            return "unknown";
        }

        bool SameDomainContract(const NameStoreContract &left, const NameStoreContract &right)
        {
            return left.Root == right.Root && left.SameShape(right);
        }

        bool SameDomainContract(const ObjectArrayContract &left, const ObjectArrayContract &right)
        {
            return left.Root == right.Root && left.ObjectArray == right.ObjectArray;
        }

        bool SameDomainContract(const UObjectLayoutContract &left, const UObjectLayoutContract &right)
        {
            return left.ObjectRoot == right.ObjectRoot && left.UObject == right.UObject &&
                   left.FName.FName == right.FName.FName;
        }

        template <typename T>
        AnalysisStatus DomainStatus(const std::vector<T> &contracts)
        {
            const T *validated = nullptr;
            bool observed = false;
            bool ambiguous = false;
            for (const T &contract : contracts)
            {
                if (contract.State == ContractState::Validated)
                {
                    if (!validated)
                        validated = &contract;
                    else if (!SameDomainContract(*validated, contract))
                        ambiguous = true;
                }
                observed = observed || contract.State == ContractState::Observed;
                ambiguous = ambiguous || contract.State == ContractState::Ambiguous;
            }
            if (validated && !ambiguous)
                return AnalysisStatus::Validated;
            if (ambiguous)
                return AnalysisStatus::Ambiguous;
            if (observed)
                return AnalysisStatus::Observed;
            return AnalysisStatus::Unsupported;
        }

        template <typename T>
        AnalysisStatus DataDomainStatus(const std::vector<T> &contracts, bool scanComplete, bool ambiguous)
        {
            if (ambiguous)
                return AnalysisStatus::Ambiguous;
            const AnalysisStatus state = DomainStatus(contracts);
            if (!scanComplete)
            {
                if (state == AnalysisStatus::Unsupported)
                    return AnalysisStatus::Partial;
                if (state == AnalysisStatus::Validated)
                    return AnalysisStatus::Observed;
            }
            return state;
        }
    } // namespace

    const char *NameStoreFamilyName(NameStoreFamily family)
    {
        switch (family)
        {
        case NameStoreFamily::Pool:
            return "pool";
        case NameStoreFamily::Array:
            return "array";
        }
        return "unknown";
    }

    const char *AnalysisStatusName(AnalysisStatus status)
    {
        switch (status)
        {
        case AnalysisStatus::Failed:
            return "failed";
        case AnalysisStatus::Unsupported:
            return "unsupported";
        case AnalysisStatus::Partial:
            return "partial";
        case AnalysisStatus::Observed:
            return "observed";
        case AnalysisStatus::Validated:
            return "validated";
        case AnalysisStatus::Complete:
            return "complete";
        case AnalysisStatus::Ambiguous:
            return "ambiguous";
        }
        return "failed";
    }

    const char *DiagnosticSeverityName(DiagnosticSeverity severity)
    {
        switch (severity)
        {
        case DiagnosticSeverity::Debug:
            return "debug";
        case DiagnosticSeverity::Info:
            return "info";
        case DiagnosticSeverity::Warning:
            return "warning";
        case DiagnosticSeverity::Error:
            return "error";
        }
        return "info";
    }

    AnalysisSession::AnalysisSession(const MemoryView &memory, const module::ModuleImage &module,
                                     AnalysisSessionOptions options) noexcept
        : memory_(memory), module_(module), options_(std::move(options))
    {
    }

    AnalysisResult AnalysisSession::Run() const
    {
        AnalysisResult result;
        const uint64_t addressSpaceGeneration = memory_.AddressSpaceGeneration();

        if (!memory_.IsInitialized())
        {
            result.Status = AnalysisStatus::Failed;
            result.Reason = "memory-not-initialized";
            result.Diagnostics.push_back({DiagnosticSeverity::Error, "ANALYSIS_MEMORY_UNAVAILABLE",
                                          "The analysis session requires an initialized memory view."});
            return result;
        }

        if (!module_.IsValid())
        {
            result.Status = AnalysisStatus::Failed;
            result.Reason = "module-invalid";
            result.Diagnostics.push_back({DiagnosticSeverity::Error, "ANALYSIS_MODULE_INVALID",
                                          "The module base or range is invalid."});
            return result;
        }

        const ImageModel image(memory_, module_);
        result.Coverage.ModuleSegments = image.ModuleSegmentCount();
        result.Coverage.ExecutableSegments = image.ExecutableSegmentCount();
        result.Coverage.ExecutableBytes = image.ExecutableBytes();

        bool imageHeaderReadable = false;
        std::array<uint8_t, 16> header{};
        if (!memory_.IsReadable(module_.base, header.size()))
        {
            result.Status = AnalysisStatus::Partial;
            result.Reason = "image-header-unreadable";
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_UNREADABLE",
                                          "The module header at the image base is not readable."});
        }
        else
        {
            const auto read = memory_.ReadBytes(module_.base, header.data(), header.size());
            if (!read.Ok())
            {
                result.Status = AnalysisStatus::Partial;
                result.Reason = "image-header-short-read";
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_SHORT_READ",
                                              "The module header read was incomplete; bytes=" + std::to_string(read.transferred)});
            }
            else if (header[0] != 0x7F || header[1] != 'E' || header[2] != 'L' || header[3] != 'F')
            {
                result.Status = AnalysisStatus::Partial;
                result.Reason = "image-header-not-elf";
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_IMAGE_HEADER_NOT_ELF",
                                              "The module header is readable but does not carry an ELF magic."});
            }
            else
            {
                imageHeaderReadable = true;
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_IMAGE_HEADER_READ",
                                              "ELF header readable; executable_bytes=" + std::to_string(result.Coverage.ExecutableBytes) +
                                                  " executable_segments=" + std::to_string(result.Coverage.ExecutableSegments)});
            }
        }

        std::string functionError;
        const FunctionIndex functions = FunctionIndex::Build(image, functionError);
        if (functions.IsValid())
        {
            result.Coverage.FunctionCount = functions.Count();
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_INDEX_READY",
                                          "functions=" + std::to_string(functions.Count()) +
                                              " first=" + common::Hex(functions.FirstStart()) +
                                              " last=" + common::Hex(functions.LastStart())});

            FunctionRange firstRange;
            if (functions.Find(functions.FirstStart(), firstRange))
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_RANGE",
                                              "first=[" + common::Hex(firstRange.Start) + "," +
                                                  common::Hex(firstRange.End) + ")"});
            }
            else
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_RANGE_UNAVAILABLE",
                                              "first=" + common::Hex(functions.FirstStart())});
            }

            FunctionRange lastRange;
            if (functions.Find(functions.LastStart(), lastRange))
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_FUNCTION_RANGE",
                                              "last=[" + common::Hex(lastRange.Start) + "," +
                                                  common::Hex(lastRange.End) + ")"});
            }
            else
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_RANGE_UNAVAILABLE",
                                              "last=" + common::Hex(functions.LastStart())});
            }
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_FUNCTION_INDEX_UNAVAILABLE",
                                          "reason=" + functionError});
        }

        std::string rangeError;
        const CodeRangeSet codeRanges = RecoverCodeRanges(memory_, module_, rangeError);
        if (codeRanges.Ranges.empty())
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_CODE_RANGE_UNAVAILABLE",
                                          "reason=" + rangeError});
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CODE_RANGE_READY",
                                          "ranges=" + std::to_string(codeRanges.Ranges.size()) +
                                              " source=" + codeRanges.Source +
                                              " unknown_mode=" + std::to_string(codeRanges.UnknownModeRanges)});
        }
        const CodeMode primaryMode = codeRanges.Ranges.empty() ? CodeMode::Unknown : codeRanges.Ranges.front().Mode;
        const auto decoder = CreateInstructionDecoder(module_.architecture, primaryMode);
        if (!decoder)
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_DECODER_UNSUPPORTED",
                                          "architecture=" + std::string(module::ModuleArchitectureName(module_.architecture)) +
                                              " mode=" + CodeModeName(primaryMode)});
        }
        else
        {
            result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_DECODER_READY",
                                          "architecture=" + std::string(module::ModuleArchitectureName(module_.architecture)) +
                                              " mode=" + CodeModeName(primaryMode)});
            if (functions.IsValid())
            {
                FunctionRange firstRange;
                if (functions.Find(functions.FirstStart(), firstRange) &&
                    firstRange.Start <= UINTPTR_MAX && firstRange.End > firstRange.Start)
                {
                    CodeWindow window(image.Memory(), 256);
                    Instruction instruction;
                    uintptr_t at = static_cast<uintptr_t>(firstRange.Start);
                    size_t decoded = 0;
                    size_t other = 0;
                    size_t clobbered = 0;
                    constexpr size_t kSampleLimit = 16;
                    const uint32_t stride = decoder->Stride();
                    while (decoded < kSampleLimit && at < firstRange.End)
                    {
                        const size_t available = static_cast<size_t>(std::min<uint64_t>(decoder->MaxInstructionBytes(),
                                                                                        firstRange.End - at));
                        if (available < stride)
                            break;
                        const uint8_t *bytes = window.At(at, available);
                        if (!bytes || !decoder->Decode(bytes, available, at, instruction))
                            break;
                        const uint32_t length = instruction.Length;
                        if (length < stride || length > available || length % stride != 0)
                            break;
                        ++decoded;
                        if (instruction.Kind == InstructionKind::Other)
                            ++other;
                        if (instruction.bClobbersAll)
                            ++clobbered;
                        at += length;
                    }
                    result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_DECODER_SAMPLE",
                                                  "decoded=" + std::to_string(decoded) +
                                                      " other=" + std::to_string(other) +
                                                      " clobbered=" + std::to_string(clobbered) +
                                                      " bytes=" + std::to_string(window.BytesFetched())});
                }
            }
        }

        bool objectContractsAmbiguous = false;
        bool uobjectLayoutsAmbiguous = false;
        bool nameContractsAmbiguous = false;
        bool nameScanCompleteWithoutPoolWitnesses = false;
        bool provisionalPoolWitnessRequired = false;
        std::vector<uintptr_t> nameRootHints = options_.NameRootHints;
        // 代码分析需要解码器与代码范围；函数索引只用于切分与角色重置
        if (decoder && !codeRanges.Ranges.empty())
        {
            NameContractScanOptions options;
            const NameContractScanResult scan = ScanNameContracts(image, functions, codeRanges, options);
            result.Coverage.ScannedInstructions = scan.Instructions;
            result.Coverage.CodeScanFetchedBytes = scan.FetchedBytes;
            result.Coverage.CodeScanDecodedBytes = scan.DecodedBytes;
            result.Coverage.CodeScanComplete = scan.IsComplete();
            result.Coverage.DecodedRanges = scan.DecodedRanges;
            result.Coverage.UnknownModeRanges = scan.UnknownModeRanges;
            const auto &recognition = scan.Recognition;
            result.Diagnostics.push_back(
                {DiagnosticSeverity::Info, "ANALYSIS_CONTRACT_RECOGNITION",
                 "decoded_ranges=" + std::to_string(scan.DecodedRanges) +
                     " unknown_mode_ranges=" + std::to_string(scan.UnknownModeRanges) +
                     " function_index_missing=" + std::to_string(scan.FunctionIndexMissing) +
                     " base_instructions=" + std::to_string(recognition.BaseInstructions) +
                     " literal_slots=" + std::to_string(recognition.LiteralSlots) +
                     " block_slots=" + std::to_string(recognition.BlockSlots) +
                     " entry_addresses=" + std::to_string(recognition.EntryAddresses) +
                     " entry_split_mismatches=" + std::to_string(recognition.EntrySplitMismatches) +
                     " header_loads=" + std::to_string(recognition.HeaderLoads) +
                     " record_attempts=" + std::to_string(recognition.RecordAttempts) +
                     " records_without_header=" + std::to_string(recognition.RecordsWithoutHeader) +
                     " rejected_blocks_offset=" + std::to_string(recognition.RejectedBlocksOffset) +
                     " rejected_blocks_bit=" + std::to_string(recognition.RejectedBlocksBit) +
                     " rejected_stride=" + std::to_string(recognition.RejectedStride) +
                     " rejected_header_offset=" + std::to_string(recognition.RejectedHeaderOffset) +
                     " rejected_string_offset=" + std::to_string(recognition.RejectedStringOffset) +
                     " rejected_length_shift=" + std::to_string(recognition.RejectedLengthShift) +
                     " rejected_id_mask=" + std::to_string(recognition.RejectedIdMask) +
                     " array_chunk_shifts=" + std::to_string(recognition.ArrayChunkShifts) +
                     " array_chunk_slots=" + std::to_string(recognition.ArrayChunkSlots) +
                     " array_entry_slots=" + std::to_string(recognition.ArrayEntrySlots) +
                     " array_entry_loads=" + std::to_string(recognition.ArrayEntryLoads) +
                     " array_index_loads=" + std::to_string(recognition.ArrayIndexLoads) +
                     " array_text_bases=" + std::to_string(recognition.ArrayTextBases) +
                     " array_record_attempts=" + std::to_string(recognition.ArrayRecordAttempts) +
                     " array_records_without_index=" + std::to_string(recognition.ArrayRecordsWithoutIndex) +
                     " array_records_without_text=" + std::to_string(recognition.ArrayRecordsWithoutText) +
                     " rejected_array_chunks_offset=" + std::to_string(recognition.RejectedArrayChunksOffset) +
                     " rejected_array_chunk_shift=" + std::to_string(recognition.RejectedArrayChunkShift) +
                     " rejected_array_entry_stride=" + std::to_string(recognition.RejectedArrayEntryStride) +
                     " rejected_array_index_offset=" + std::to_string(recognition.RejectedArrayIndexOffset) +
                     " rejected_array_string_offset=" + std::to_string(recognition.RejectedArrayStringOffset) +
                     " incomplete_records=" + std::to_string(recognition.IncompleteRecords) +
                     " contract_limit_hits=" + std::to_string(recognition.ContractLimitHits) +
                     " rejected_index_origins=" + std::to_string(recognition.RejectedIndexOrigins) +
                     " root_hint_attempts=" + std::to_string(recognition.RootHintAttempts) +
                     " root_hints=" + std::to_string(scan.RootHints.size()) +
                     " root_hint_limit_hits=" + std::to_string(recognition.RootHintLimitHits) +
                     " accessor_summaries=" + std::to_string(recognition.AccessorSummaries) +
                     " accessor_instructions=" + std::to_string(recognition.AccessorInstructions) +
                     " accessor_limit_hits=" + std::to_string(recognition.AccessorLimitHits) +
                     " root_hints_complete=" + std::to_string(scan.RootHintsComplete())});
            if (!scan.Error.empty())
            {
                result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_CONTRACT_SCAN_FAILED",
                                              "reason=" + scan.Error});
            }
            result.Diagnostics.push_back(
                {scan.Contracts.empty() || !result.Coverage.CodeScanComplete ? DiagnosticSeverity::Warning
                                                                             : DiagnosticSeverity::Info,
                 scan.Contracts.empty() ? "ANALYSIS_CONTRACT_SCAN_EMPTY" : "ANALYSIS_CONTRACT_SCAN",
                 "instructions=" + std::to_string(scan.Instructions) +
                     " function_starts=" + std::to_string(scan.FunctionStarts) +
                     " contracts=" + std::to_string(scan.Contracts.size()) +
                     " skipped_prefix_bytes=" + std::to_string(scan.SkippedPrefixBytes) +
                     " unreadable_segments=" + std::to_string(scan.UnreadableSegments) +
                     " segments_without_function_start=" + std::to_string(scan.SegmentsWithoutFunctionStart) +
                     " read_truncated_segments=" + std::to_string(scan.ReadTruncatedSegments) +
                     " decode_truncated_segments=" + std::to_string(scan.DecodeTruncatedSegments) +
                     " extent_truncated_segments=" + std::to_string(scan.ExtentTruncatedSegments) +
                     " budget_exhausted=" + std::to_string(scan.BudgetExhausted) +
                     " complete=" + std::to_string(result.Coverage.CodeScanComplete)});
            result.NameStores = scan.Contracts;
            nameRootHints.insert(nameRootHints.end(), scan.RootHints.begin(), scan.RootHints.end());
        }

        {
            NameStoreScanResult names = ScanNameStores(image, result.NameStores, nameRootHints);
            nameContractsAmbiguous = names.ContractsAmbiguous;
            nameScanCompleteWithoutPoolWitnesses = names.IsCompleteWithoutProvisionalPoolWitnesses();
            provisionalPoolWitnessRequired = names.ProvisionalPoolWitnessRequired;
            result.AddressSpaceChanged = names.AddressSpaceChanged;
            result.Coverage.NameScanPlannedBytes = names.PlannedBytes;
            result.Coverage.NameScanReadBytes = names.ScannedBytes;
            result.Coverage.NameScanComplete = names.IsComplete();
            result.NameStores = std::move(names.Contracts);
            result.NameValidations = std::move(names.Validations);
            result.Diagnostics.push_back(
                {result.Coverage.NameScanComplete ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                 "ANALYSIS_NAME_DATA_SCAN",
                 "planned_bytes=" + std::to_string(names.PlannedBytes) +
                     " scanned_bytes=" + std::to_string(names.ScannedBytes) +
                     " scan_read_failures=" + std::to_string(names.ScanReadFailures) +
                     " candidate_read_failures=" + std::to_string(names.CandidateReadFailures) +
                     " probe_read_failures=" + std::to_string(names.ProbeReadFailures) +
                     " root_window_read_failures=" + std::to_string(names.RootWindowReadFailures) +
                     " reference_read_failures=" + std::to_string(names.ReferenceReadFailures) +
                     " reference_paths=" + std::to_string(names.ReferencePaths) +
                     " discarded_references=" + std::to_string(names.DiscardedReferences) +
                     " rejected_candidates=" + std::to_string(names.RejectedCandidates) +
                     " rejected_pool_aliases=" + std::to_string(names.RejectedPoolAliases) +
                     " strong_pool_prefixes=" + std::to_string(names.StrongPoolPrefixes) +
                     " strong_array_prefixes=" + std::to_string(names.StrongArrayPrefixes) +
                     " pointer_roots=" + std::to_string(names.PointerRoots) +
                     " tables=" + std::to_string(names.Tables) +
                     " candidates=" + std::to_string(names.Candidates) +
                     " validated_candidates=" + std::to_string(names.ValidatedCandidates) +
                     " unresolved_arrays=" + std::to_string(names.UnresolvedArrays) +
                     " unresolved_pools=" + std::to_string(names.UnresolvedPools) +
                     " read_operations=" + std::to_string(names.ReadOperations) +
                     " read_bytes=" + std::to_string(names.ReadBytes) +
                     " budget_exhausted=" + std::to_string(names.BudgetExhausted) +
                     " resource_limit_reached=" + std::to_string(names.ResourceLimitReached) +
                     " validation_incomplete=" + std::to_string(names.ValidationIncomplete) +
                     " provisional_pool_witness_required=" +
                     std::to_string(names.ProvisionalPoolWitnessRequired) +
                     " contracts_ambiguous=" + std::to_string(names.ContractsAmbiguous) +
                     " address_space_changed=" + std::to_string(names.AddressSpaceChanged) +
                     " complete=" + std::to_string(result.Coverage.NameScanComplete) +
                     (names.Error.empty() ? "" : " error=" + names.Error)});
            for (const auto &root : names.Roots)
            {
                result.Diagnostics.push_back(
                    {root.Outcome == "validated" ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                     "ANALYSIS_NAME_ROOT",
                     "family=" + std::string(NameStoreFamilyName(root.Family)) +
                         " reference=" + common::Hex(root.Reference) + " table=" + common::Hex(root.Table) +
                         " first_block=" + common::Hex(root.FirstBlock) + " outcome=" + root.Outcome});
            }
            for (size_t index = 0; index < result.NameStores.size(); ++index)
            {
                const NameStoreContract &contract = result.NameStores[index];
                const NameValidation &validation = result.NameValidations[index];
                const bool validated = validation.IsValidated();
                const bool isPool = contract.Family == NameStoreFamily::Pool;

                const std::string root = validation.Root != 0 ? common::Hex(validation.Root)
                                         : contract.Root == 0 ? "unresolved"
                                                              : common::Hex(contract.Root);
                const std::string target = "target=NameStore family=" + std::string(NameStoreFamilyName(contract.Family)) +
                                           " root=" + root;
                std::string contractMessage = target;
                if (isPool)
                {
                    const NamePoolFields &fields = contract.NamePool;
                    contractMessage += " blocks_offset=" + std::to_string(fields.BlocksOffset) +
                                       " blocks_bit=" + std::to_string(fields.BlocksBit) +
                                       " entry_stride=" + std::to_string(fields.EntryStride) +
                                       " header_offset=" + std::to_string(fields.HeaderOffset) +
                                       " string_offset=" + std::to_string(fields.StringOffset) +
                                       " length_shift=" + std::to_string(fields.LengthShift) +
                                       " wide_mask=" + std::to_string(fields.WideMask);
                }
                else
                {
                    const NameArrayFields &fields = contract.NameArray;
                    contractMessage += " chunks_offset=" + std::to_string(fields.ChunksOffset) +
                                       " chunk_shift=" + std::to_string(fields.ChunkShift) +
                                       " slot_stride=" + std::to_string(fields.SlotStride) +
                                       " entry_index_offset=" + std::to_string(fields.EntryIndexOffset) +
                                       " string_offset=" + std::to_string(fields.StringOffset);
                }
                contractMessage += " complete=" + std::to_string(contract.Complete()) +
                                   " state=" + ContractStateName(contract.State) +
                                   " evidence_sites=" + std::to_string(contract.Evidence.size());
                for (const EvidenceStep &step : contract.Evidence)
                {
                    if (step.Kind == EvidenceKind::GlobalBase)
                        contractMessage += " global_site=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::UnresolvedRoot)
                        contractMessage += " unresolved_at=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::DataTable)
                        contractMessage += " data_table=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::DataReference)
                        contractMessage += " data_reference=" + common::Hex(step.Site);
                    else if (step.Kind == EvidenceKind::ObjectNameIndexWitness)
                        contractMessage += " object_name_index_witness=" + common::Hex(step.Site) +
                                           ":" + std::to_string(step.Value);
                    else if (step.Kind == EvidenceKind::NameWidthDataWitness)
                        contractMessage += " name_width_data_witness=" + common::Hex(step.Site) +
                                           ":" + std::to_string(step.Value);
                }
                result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_CONTRACT", std::move(contractMessage)});

                if (validation.Decoder)
                {
                    const NameTextCodec &decoderValue = *validation.Decoder;
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_DECODER",
                         "family=" + std::string(NameTextFamilyName(decoderValue.Family)) +
                             " key=" + std::to_string(decoderValue.Key) +
                             " key_source=" + NameKeySourceName(decoderValue.Family) +
                             " known_pairs=" + std::to_string(validation.KnownMatched) +
                             " plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                             std::to_string(validation.KnownWalked) +
                             " consistency=" + std::to_string(validation.KnownMatched) + "/" +
                             std::to_string(validation.KnownMatched) +
                             " samples=" + std::to_string(validation.Block0Valid + validation.HighBlockValid) + "/" +
                             std::to_string(validation.Block0Samples + validation.HighBlockSamples) +
                             " narrow_samples=" + std::to_string(validation.NarrowSamples) +
                             " wide_samples=" + std::to_string(validation.WideSamples) +
                             " walked=" + std::to_string(validation.KnownWalked) +
                             " status=" + (validation.DecoderValidated ? "validated" : "observed")});
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_KNOWN_NAMES",
                         "target=" + std::string(isPool ? "NamePool" : "NameArray") +
                             " family=" + NameTextFamilyName(decoderValue.Family) +
                             " matched=" + std::to_string(validation.KnownMatched) +
                             " plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                             std::to_string(validation.KnownWalked) +
                             " names=" + validation.KnownNamesPreview});
                }

                std::string validationMessage = target;
                if (!validated)
                    validationMessage += " reason=" + validation.Failure;

                if (!isPool)
                {
                    validationMessage += " chunks=" + common::Hex(validation.BlocksAddress) +
                                         " chunk0=" + common::Hex(validation.Block0) +
                                         " block_size=" + std::to_string(validation.BlockSize);
                }
                else if (validated)
                {
                    if (!validation.BoundaryReadable)
                    {
                        result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_BOUNDARY_UNAVAILABLE",
                                                      target + " " + validation.BoundaryDetail});
                    }
                    validationMessage += " blocks=" + common::Hex(validation.BlocksAddress) +
                                         " block0=" + common::Hex(validation.Block0) +
                                         " current_block=" + std::to_string(validation.CurrentBlock) +
                                         " byte_cursor=" + std::to_string(validation.ByteCursor) +
                                         " block_size=" + std::to_string(validation.BlockSize) +
                                         " published_blocks=" + std::to_string(validation.AllocatedBlocks) +
                                         " boundary=" + (validation.BoundaryReadable ? validation.BoundaryDetail : "unavailable") +
                                         " current_offset=" + std::to_string(validation.CurrentBlockOffset) +
                                         " cursor_offset=" + std::to_string(validation.ByteCursorOffset);
                }
                if (validated || !isPool)
                {
                    validationMessage += " known_names=" + std::to_string(validation.KnownMatched) +
                                         " known_plausible=" + std::to_string(validation.KnownPlausible) + "/" +
                                         std::to_string(validation.KnownWalked);
                    if (!isPool)
                        validationMessage += " element_index=" + std::to_string(validation.ElementIndexMatched) + "/" +
                                             std::to_string(validation.ElementIndexTested);
                    validationMessage += " block0_samples=" + std::to_string(validation.Block0Valid) + "/" +
                                         std::to_string(validation.Block0Samples) +
                                         " high_block_samples=" + std::to_string(validation.HighBlockValid) + "/" +
                                         std::to_string(validation.HighBlockSamples);
                }
                validationMessage += " attempts=" + std::to_string(validation.AttemptedRoots) +
                                     " root_ambiguous=" + std::to_string(validation.RootAmbiguous) +
                                     " evidence_complete=" + std::to_string(validation.EvidenceComplete) +
                                     " snapshot_changed=" + std::to_string(validation.SnapshotChanged) +
                                     " read_budget_exhausted=" + std::to_string(validation.ReadBudgetExhausted) +
                                     " resource_limit_reached=" + std::to_string(validation.ResourceLimitReached) +
                                     " required_read_failed=" + std::to_string(validation.RequiredReadFailed) +
                                     " read_operations=" + std::to_string(validation.ReadOperations) +
                                     " read_bytes=" + std::to_string(validation.ReadBytes) +
                                     " read_failures=" + std::to_string(validation.ReadFailures);
                if (validated)
                {
                    validationMessage += " state=validated";
                    result.Diagnostics.push_back({DiagnosticSeverity::Info, "ANALYSIS_VALIDATION",
                                                  std::move(validationMessage)});
                }
                else
                {
                    if (!validation.FailureDetail.empty())
                        validationMessage += " detail=" + validation.FailureDetail;
                    if (!validation.LayoutDetail.empty())
                        validationMessage += " layout_detail=" + validation.LayoutDetail;
                    if (isPool)
                    {
                        if (validation.AllocatedBlocks != 0)
                            validationMessage += " published_blocks=" + std::to_string(validation.AllocatedBlocks);
                        if (!validation.BoundaryDetail.empty())
                            validationMessage += " boundary=" + validation.BoundaryDetail;
                        if (validation.CurrentBlockOffset >= 0)
                            validationMessage += " current_offset=" + std::to_string(validation.CurrentBlockOffset) +
                                                 " cursor_offset=" + std::to_string(validation.ByteCursorOffset);
                    }
                    if (!validation.FirstEntryHex.empty())
                        validationMessage += " raw_entry0=" + validation.FirstEntryHex;
                    result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_VALIDATION_FAILED",
                                                  std::move(validationMessage)});
                }
            }
        }

        // 数据阶段独立于代码分析
        // 即使解码器或函数索引不可用，内存中的结构证据仍应产生结论，而不是被整体跳过
        {
            NameStoreView dataNameView;
            NameTextCodec dataNameDecoder{};
            if (result.Coverage.NameScanComplete && !nameContractsAmbiguous && !result.AddressSpaceChanged &&
                DomainStatus(result.NameStores) == AnalysisStatus::Validated)
            {
                size_t selected = result.NameStores.size();
                for (size_t index = 0; index < result.NameStores.size(); ++index)
                {
                    if (result.NameStores[index].State == ContractState::Validated)
                    {
                        selected = index;
                        break;
                    }
                }
                if (selected < result.NameStores.size())
                {
                    const auto found = std::find_if(result.NameValidations.begin(), result.NameValidations.end(),
                                                    [&](const NameValidation &validation)
                                                    { return validation.ContractIndex == selected && validation.IsBindable() &&
                                                             validation.Decoder.has_value(); });
                    if (found != result.NameValidations.end())
                    {
                        dataNameView = NameStoreView::From(result.NameStores[selected]);
                        dataNameView.Root = found->Root;
                        if (dataNameView.Family == NameStoreFamily::Pool)
                        {
                            dataNameView.PublishedBlocks = found->CurrentBlock + 1;
                            dataNameView.PublishedByteCursor = found->ByteCursor;
                        }
                        dataNameDecoder = *found->Decoder;
                    }
                }
            }
            const ObjectContractScanResult objectScan =
                ScanObjectContracts(image, dataNameView, dataNameDecoder, ObjectContractScanOptions{},
                                    result.NameValidations);
            objectContractsAmbiguous = objectScan.ContractsAmbiguous;
            uobjectLayoutsAmbiguous = objectScan.UObjectLayoutsAmbiguous;
            result.AddressSpaceChanged = result.AddressSpaceChanged || objectScan.AddressSpaceChanged;
            result.Coverage.DataScanPlannedBytes = objectScan.PlannedBytes;
            result.Coverage.DataScanReadBytes = objectScan.ScannedBytes;
            result.Coverage.ObjectArrayScanComplete = objectScan.IsObjectArrayComplete();
            result.Coverage.ObjectScanComplete = objectScan.IsComplete();
            std::set<size_t> provisionalPoolContracts;
            for (const NameValidation &validation : result.NameValidations)
            {
                if (validation.Family == NameStoreFamily::Pool && validation.ProvisionalPool)
                    provisionalPoolContracts.insert(validation.ContractIndex);
            }
            std::set<size_t> pendingPoolContracts;
            std::map<size_t, std::pair<NameStoreContract, NameValidation>> pendingPoolPromotions;
            std::map<size_t, ::nextdumper::analysis::NamePoolWitness> pendingPoolWitnesses;
            std::set<size_t> confirmedPoolContracts;
            uint64_t poolObjectWitnessRejected = 0;
            uint64_t poolFinalValidationRejected = 0;
            if (objectScan.NamePoolWitnessAmbiguous)
                nameContractsAmbiguous = true;
            if (objectScan.NamePoolWitnessSearchComplete && !objectScan.NamePoolWitnessAmbiguous &&
                !objectScan.ContractsAmbiguous && !objectScan.AddressSpaceChanged)
            {
                for (const ::nextdumper::analysis::NamePoolWitness &witness : objectScan.NamePoolWitnesses)
                {
                    if (!witness.FreshConfirmed || witness.ContractIndex >= result.NameStores.size() ||
                        witness.ContractIndex >= result.NameValidations.size())
                        continue;
                    const NameValidation &observed = result.NameValidations[witness.ContractIndex];
                    if (!observed.ProvisionalPool || observed.Root != witness.Root ||
                        result.NameStores[witness.ContractIndex].Family != NameStoreFamily::Pool)
                        continue;
                    const auto objectSource = std::find_if(objectScan.Contracts.begin(), objectScan.Contracts.end(),
                                                           [&](const ObjectArrayContract &contract)
                                                           {
                                                               return contract.Root == witness.ObjectRoot &&
                                                                      contract.PublicationSafe &&
                                                                      contract.ObjectArray.Complete() &&
                                                                      std::any_of(contract.Evidence.begin(), contract.Evidence.end(),
                                                                                  [&](const EvidenceStep &step)
                                                                                  { return step.Kind == EvidenceKind::TableLoad &&
                                                                                           step.Value == witness.StorageRoot; });
                                                           });
                    if (objectSource == objectScan.Contracts.end())
                        continue;
                    const ObjectArrayFields &objectFields = objectSource->ObjectArray;
                    const auto validateObjectWitnesses = [&]()
                    {
                        if (witness.Objects.size() != witness.NamesResolved || witness.Objects.size() < 8 ||
                            objectFields.ItemStride <= 0 || objectFields.ItemIndexOffset < 0 ||
                            objectFields.ItemObjectOffset != 0 ||
                            objectFields.ItemIndexOffset != witness.InternalIndexOffset)
                            return false;
                        const auto fieldAddress = [](uintptr_t base, int32_t offset) -> std::optional<uintptr_t>
                        {
                            if (offset < 0 || static_cast<uintptr_t>(offset) > UINTPTR_MAX - base)
                                return std::nullopt;
                            return base + static_cast<uintptr_t>(offset);
                        };
                        const auto storageAddress = fieldAddress(witness.ObjectRoot, objectFields.ObjectsOffset);
                        const auto countAddress = fieldAddress(witness.ObjectRoot, objectFields.NumElementsOffset);
                        uintptr_t storage = 0;
                        int32_t count = 0;
                        if (!storageAddress || !countAddress ||
                            !memory_.ReadFreshBytes(*storageAddress, &storage, sizeof(storage)).Ok() ||
                            storage != witness.StorageRoot ||
                            !memory_.ReadFreshBytes(*countAddress, &count, sizeof(count)).Ok() ||
                            count != static_cast<int32_t>(objectSource->Observation.Count))
                            return false;
                        for (const NamePoolObjectWitness &sample : witness.Objects)
                        {
                            if (sample.ObjectIndex < 0 || sample.ObjectIndex >= count)
                                return false;
                            const int32_t chunkIndex = objectFields.Fixed
                                                           ? 0
                                                           : sample.ObjectIndex / objectFields.ElementsPerChunk;
                            const int32_t within = objectFields.Fixed
                                                       ? sample.ObjectIndex
                                                       : sample.ObjectIndex % objectFields.ElementsPerChunk;
                            uintptr_t chunk = storage;
                            if (!objectFields.Fixed)
                            {
                                if (chunkIndex < 0 ||
                                    static_cast<uint32_t>(chunkIndex) >= objectSource->Observation.Chunks)
                                    return false;
                                const uint64_t chunkOffset = static_cast<uint64_t>(chunkIndex) * sizeof(uintptr_t);
                                if (chunkOffset > UINTPTR_MAX || chunkOffset > UINTPTR_MAX - storage)
                                    return false;
                                const uintptr_t chunkSlot = storage + static_cast<uintptr_t>(chunkOffset);
                                if (!memory_.ReadFreshBytes(chunkSlot, &chunk, sizeof(chunk)).Ok() || chunk == 0)
                                    return false;
                            }
                            if (within < 0)
                                return false;
                            const uint64_t itemOffset = static_cast<uint64_t>(within) *
                                                        static_cast<uint64_t>(objectFields.ItemStride);
                            if (itemOffset > UINTPTR_MAX || itemOffset > UINTPTR_MAX - chunk)
                                return false;
                            const uintptr_t item = chunk + static_cast<uintptr_t>(itemOffset);
                            const auto indexAddress = fieldAddress(sample.Object, witness.InternalIndexOffset);
                            uintptr_t object = 0;
                            int32_t objectIndex = -1;
                            int32_t rawNameIndex = -1;
                            uintptr_t vtable = 0;
                            uintptr_t function = 0;
                            if (item != sample.Item || !indexAddress ||
                                !memory_.ReadFreshBytes(item, &object, sizeof(object)).Ok() || object != sample.Object ||
                                !memory_.ReadFreshBytes(*indexAddress, &objectIndex, sizeof(objectIndex)).Ok() ||
                                objectIndex != sample.ObjectIndex ||
                                !memory_.ReadFreshBytes(sample.NameAddress, &rawNameIndex, sizeof(rawNameIndex)).Ok() ||
                                rawNameIndex != sample.RawNameIndex ||
                                !memory_.ReadFreshBytes(sample.Object, &vtable, sizeof(vtable)).Ok() || vtable == 0 ||
                                !memory_.ReadFreshBytes(vtable, &function, sizeof(function)).Ok() || function == 0 ||
                                !memory_.IsExecutable(function, sizeof(uintptr_t)))
                                return false;
                        }
                        return true;
                    };
                    auto candidate = result.NameStores[witness.ContractIndex];
                    candidate.NamePool = witness.Fields;
                    candidate.Evidence.insert(candidate.Evidence.end(), witness.Evidence.begin(), witness.Evidence.end());
                    candidate.State = ContractState::Observed;
                    if (!validateObjectWitnesses())
                    {
                        ++poolObjectWitnessRejected;
                        continue;
                    }
                    const uint64_t generation = memory_.AddressSpaceGeneration();
                    NameValidationOptions confirmationOptions;
                    confirmationOptions.PoolObjectWitnesses = witness.Objects;
                    confirmationOptions.PoolObjectsTested = witness.ObjectsTested;
                    confirmationOptions.PoolUObjectNameOffset = witness.UObjectNameOffset;
                    confirmationOptions.PoolInternalIndexOffset = witness.InternalIndexOffset;
                    NameValidation confirmed = ValidateNameStoreAt(memory_, candidate, observed.Root,
                                                                   witness.ContractIndex, confirmationOptions);
                    if (!confirmed.IsBindable() || confirmed.Root != observed.Root || confirmed.Block0 != observed.Block0 ||
                        !observed.ProvisionalPool->BoundaryReadable ||
                        confirmed.CurrentBlock != observed.ProvisionalPool->CurrentBlock ||
                        confirmed.ByteCursor != observed.ProvisionalPool->ByteCursor ||
                        confirmed.CurrentBlockOffset != observed.ProvisionalPool->CurrentBlockOffset ||
                        confirmed.ByteCursorOffset != observed.ProvisionalPool->ByteCursorOffset ||
                        memory_.AddressSpaceGeneration() != generation ||
                        !confirmed.Decoder || confirmed.Decoder->Family != witness.Decoder.Family ||
                        confirmed.Decoder->Key != witness.Decoder.Key || !validateObjectWitnesses() ||
                        memory_.AddressSpaceGeneration() != generation)
                    {
                        ++poolFinalValidationRejected;
                        continue;
                    }
                    candidate.State = ContractState::Validated;
                    pendingPoolContracts.insert(witness.ContractIndex);
                    pendingPoolPromotions.emplace(witness.ContractIndex,
                                                  std::make_pair(std::move(candidate), std::move(confirmed)));
                    pendingPoolWitnesses.emplace(witness.ContractIndex, witness);
                }
            }
            const bool provisionalPoolsResolved = !provisionalPoolWitnessRequired ||
                                                  (!provisionalPoolContracts.empty() &&
                                                   pendingPoolContracts == provisionalPoolContracts);
            const bool promotionSetClosed = nameScanCompleteWithoutPoolWitnesses && provisionalPoolsResolved;
            if (promotionSetClosed)
            {
                for (auto &[contractIndex, promotion] : pendingPoolPromotions)
                {
                    result.NameStores[contractIndex] = std::move(promotion.first);
                    result.NameValidations[contractIndex] = std::move(promotion.second);
                    confirmedPoolContracts.insert(contractIndex);
                    const auto &witness = pendingPoolWitnesses.at(contractIndex);
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_WITNESS",
                         "status=validated root=" + common::Hex(witness.Root) +
                             " object_root=" + common::Hex(witness.ObjectRoot) +
                             " name_offset=" + std::to_string(witness.UObjectNameOffset) +
                             " blocks_bit=" + std::to_string(witness.Fields.BlocksBit) +
                             " entry_stride=" + std::to_string(witness.Fields.EntryStride) +
                             " wide_mask=" + std::to_string(witness.Fields.WideMask) +
                             " names=" + std::to_string(witness.NamesResolved) +
                             " unique_names=" + std::to_string(witness.UniqueNames) +
                             " blocks=" + std::to_string(witness.BlocksWitnessed) +
                             " narrow=" + std::to_string(witness.NarrowEntries) +
                             " wide=" + std::to_string(witness.WideEntries) +
                             " fresh_confirmed=1"});
                }
            }
            result.Coverage.NameScanComplete = promotionSetClosed;
            if (provisionalPoolWitnessRequired && !promotionSetClosed)
            {
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Warning,
                     "ANALYSIS_NAME_POOL_WITNESS",
                      "status=observed required_candidates=" + std::to_string(provisionalPoolContracts.size()) +
                          " pending_candidates=" + std::to_string(pendingPoolContracts.size()) +
                          " base_scan_complete=" + std::to_string(nameScanCompleteWithoutPoolWitnesses) +
                          " search_complete=" + std::to_string(objectScan.NamePoolWitnessSearchComplete) +
                          " ambiguous=" + std::to_string(objectScan.NamePoolWitnessAmbiguous) +
                          " search_started=" + std::to_string(objectScan.NamePoolWitnessStats.SearchesStarted) +
                          " eligible_pool_contracts=" + std::to_string(objectScan.NamePoolWitnessStats.EligiblePoolContracts) +
                          " combinations_tested=" + std::to_string(objectScan.NamePoolWitnessStats.CandidateCombinationsTested) +
                          " reject_resolved=" + std::to_string(objectScan.NamePoolWitnessStats.RejectResolvedCoverage) +
                          " reject_unique=" + std::to_string(objectScan.NamePoolWitnessStats.RejectUniqueNames) +
                          " reject_blocks=" + std::to_string(objectScan.NamePoolWitnessStats.RejectBlockCoverage) +
                          " reject_narrow=" + std::to_string(objectScan.NamePoolWitnessStats.RejectNarrowEntries) +
                          " reject_wide=" + std::to_string(objectScan.NamePoolWitnessStats.RejectWideEntries) +
                          " reject_known=" + std::to_string(objectScan.NamePoolWitnessStats.RejectKnownNames) +
                          " reject_index_alias=" + std::to_string(objectScan.NamePoolWitnessStats.RejectInternalIndexAlias) +
                          " fresh_failures=" + std::to_string(objectScan.NamePoolWitnessStats.FreshConfirmationFailures) +
                          " witnesses_accepted=" + std::to_string(objectScan.NamePoolWitnessStats.WitnessesAccepted) +
                          " object_recheck_rejected=" + std::to_string(poolObjectWitnessRejected) +
                          " final_validation_rejected=" + std::to_string(poolFinalValidationRejected)});
            }
            for (const ::nextdumper::analysis::NamePoolWitness &witness : objectScan.NamePoolWitnesses)
            {
                if (confirmedPoolContracts.contains(witness.ContractIndex))
                    continue;
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_NAME_POOL_OBSERVATION",
                     "root=" + common::Hex(witness.Root) + " object_root=" + common::Hex(witness.ObjectRoot) +
                         " name_offset=" + std::to_string(witness.UObjectNameOffset) +
                         " blocks_bit=" + std::to_string(witness.Fields.BlocksBit) +
                         " entry_stride=" + std::to_string(witness.Fields.EntryStride) +
                         " wide_mask=" + std::to_string(witness.Fields.WideMask) +
                         " names=" + std::to_string(witness.NamesResolved) +
                         " unique_names=" + std::to_string(witness.UniqueNames) +
                         " blocks=" + std::to_string(witness.BlocksWitnessed) +
                         " narrow=" + std::to_string(witness.NarrowEntries) +
                         " wide=" + std::to_string(witness.WideEntries) +
                         " fresh_confirmed=" + std::to_string(witness.FreshConfirmed)});
            }
            for (const UObjectLayoutContract &contract : objectScan.UObjectLayouts)
            {
                result.UObjectLayouts.push_back(contract);
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_UOBJECT_LAYOUT",
                     "root=" + common::Hex(contract.ObjectRoot) +
                         " name=" + std::to_string(contract.UObject.Name) +
                         " index=" + std::to_string(contract.UObject.InternalIndex) +
                         " class=" + std::to_string(contract.UObject.Class) +
                         " outer=" + std::to_string(contract.UObject.Outer) +
                         " structural_complete=" + std::to_string(contract.UObject.StructuralComplete()) +
                         " complete=" + std::to_string(contract.UObject.Complete()) +
                         " publication_safe=" + std::to_string(contract.PublicationSafe) +
                         " fname_status=" + ContractStateName(contract.FName.State) +
                         " state=" + ContractStateName(contract.State)});
            }
            for (const ObjectArrayContract &contract : objectScan.Contracts)
            {
                result.ObjectArrays.push_back(contract);
                const ObjectArrayFields &fields = contract.ObjectArray;
                const ObjectArrayObservation &observation = contract.Observation;
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_CONTRACT",
                     "target=ObjectArray root=" + common::Hex(contract.Root) +
                         " kind=" + std::string(fields.Fixed ? "fixed" : "chunked") +
                         " count=" + std::to_string(observation.Count) +
                         " max_elements=" + std::to_string(observation.MaxElements) +
                         " chunks=" + std::to_string(observation.Chunks) +
                         " elements_per_chunk=" + std::to_string(fields.ElementsPerChunk) +
                         " item_stride=" + std::to_string(fields.ItemStride) +
                         " item_index=" + std::to_string(fields.ItemIndexOffset) +
                         " field_offsets=" + std::to_string(fields.MaxElementsOffset) + "/" +
                         std::to_string(fields.NumElementsOffset) + "/" +
                         std::to_string(fields.MaxChunksOffset) + "/" +
                         std::to_string(fields.NumChunksOffset) +
                         " objects_offset=" + std::to_string(fields.ObjectsOffset) +
                         " publication_safe=" + std::to_string(contract.PublicationSafe) +
                         " state=" + ContractStateName(contract.State)});
            }
            for (const ObjectSeedEvidence &seed : objectScan.Seeds)
            {
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_SEED",
                     "root=" + common::Hex(seed.Root) + " storage=" + common::Hex(seed.Storage) +
                         " declared=" + std::to_string(seed.DeclaredCount) +
                         " stride=" + std::to_string(seed.ItemStride) +
                         " index=" + std::to_string(seed.ItemIndexOffset) +
                         " chunk_size=" + std::to_string(seed.ElementsPerChunk) +
                         " header=" + std::to_string(seed.HeaderFound) +
                         " sample_count=" + std::to_string(seed.SampleCount) +
                         " sample_min_index=" + std::to_string(seed.SampleMinIndex) +
                         " sample_max_index=" + std::to_string(seed.SampleMaxIndex) +
                         " sample_valid_total=" + std::to_string(seed.SampleValidTotal) +
                         " uobject_offsets=" + std::to_string(seed.NameOffset) + "/" +
                         std::to_string(seed.IndexOffset) + "/" + std::to_string(seed.ClassOffset) + "/" +
                         std::to_string(seed.OuterOffset) + " index_hits=" + std::to_string(seed.IndexHits) +
                         " class_hits=" + std::to_string(seed.ClassHits) +
                         " class_targets=" + std::to_string(seed.ClassTargets) +
                         " class_fixed_points=" + std::to_string(seed.ClassFixedPoints) +
                         " class_meta_classes=" + std::to_string(seed.ClassMetaClasses) +
                         " class_candidates=" + std::to_string(seed.ClassCandidates) +
                         " class_cycles=" + std::to_string(seed.ClassCycles) +
                         " class_cycle_rejections=" + std::to_string(seed.ClassCycleRejections) +
                         " probe_depth_limits=" + std::to_string(seed.FieldDepthLimitHits) +
                         " outer_hits=" + std::to_string(seed.OuterHits) +
                         " outer_unique=" + std::to_string(seed.OuterUnique) +
                         " outer_terminated=" + std::to_string(seed.OuterTerminated) +
                         " outer_candidates=" + std::to_string(seed.OuterCandidates) +
                         " outer_cycles=" + std::to_string(seed.OuterCycles) +
                         " outer_cycle_rejections=" + std::to_string(seed.OuterCycleRejections) +
                         " structural_reads=" + std::to_string(seed.FieldReads) +
                         " structural_probe_read_failures=" + std::to_string(seed.FieldReadFailures) +
                         " structural_snapshot_changes=" + std::to_string(seed.FieldSnapshotChanges) +
                         " structural_budget_exhausted=" + std::to_string(seed.FieldBudgetExhausted) +
                         " structural_search_complete=" + std::to_string(seed.FieldSearchComplete) +
                         " structural_evidence_complete=" + std::to_string(seed.FieldEvidenceComplete) +
                         " calibration=" + seed.CalibrationDetail});
                for (const ObjectOuterCandidateEvidence &candidate : seed.OuterEvidence)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_OUTER_CANDIDATE",
                         "root=" + common::Hex(seed.HeaderRoot) + " offset=" + std::to_string(candidate.Offset) +
                             " null=" + std::to_string(candidate.Nulls) + " hits=" + std::to_string(candidate.Hits) +
                             " targets=" + std::to_string(candidate.Targets) +
                             " terminated=" + std::to_string(candidate.Terminated) +
                             " cycles=" + std::to_string(candidate.Cycles) +
                             " contradictions=" + std::to_string(candidate.Contradictions) +
                             " unresolved=" + std::to_string(candidate.Unresolved) +
                             " type_witnesses=" + std::to_string(candidate.TypeWitnesses) +
                             " shape=" + std::to_string(candidate.Shape) +
                             " package_like_confirmed=" + std::to_string(candidate.PackageLikeConfirmed) +
                             " owner_class=" + common::Hex(candidate.OwnerClass) +
                             " relation_contradicted=" + std::to_string(candidate.RelationContradicted)});
                }
            }
            for (const ObjectStoreEvidence &storeEvidence : objectScan.StoreEvidence)
            {
                std::string refSlots;
                for (const uintptr_t slot : storeEvidence.ReferenceSamples)
                {
                    if (!refSlots.empty())
                        refSlots += ",";
                    refSlots += common::Hex(slot);
                }
                std::string chunkPointers;
                for (const uintptr_t chunk : storeEvidence.ChunkPointers)
                {
                    if (!chunkPointers.empty())
                        chunkPointers += ",";
                    chunkPointers += common::Hex(chunk);
                }
                result.Diagnostics.push_back(
                    {storeEvidence.Result == "contract" ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                     "ANALYSIS_OBJECT_STORE",
                     "order=" + std::to_string(storeEvidence.Order) +
                         " root=" + common::Hex(storeEvidence.Root) +
                         " mode=" + (storeEvidence.Fixed ? "fixed" : "chunked") +
                         " refs=" + std::to_string(storeEvidence.ReferenceCount) +
                         " ref_slots=" + refSlots +
                         " item_stride=" + std::to_string(storeEvidence.ItemStride) +
                         " item_index=" + std::to_string(storeEvidence.ItemIndexOffset) +
                         " prefix=" + std::to_string(storeEvidence.PrefixValid) + "/" +
                         std::to_string(storeEvidence.PrefixTested) +
                         " chunks=" + std::to_string(storeEvidence.ChunkCount) +
                         " chunk_ptrs=" + chunkPointers +
                         " scan_bytes_at_start=" + std::to_string(storeEvidence.FullScanBytesAtStart) +
                         " object_checks_at_start=" + std::to_string(storeEvidence.FullScanObjectChecksAtStart) +
                         " headers=" + std::to_string(storeEvidence.HeaderCount) +
                         " header_evidence=" + std::to_string(storeEvidence.Headers.size()) +
                         " max_count=" + std::to_string(storeEvidence.MaxHeaderCount) +
                         " full_scans=" + std::to_string(storeEvidence.FullScanCount) +
                         " full_scan_reuses=" + std::to_string(storeEvidence.FullScanReuses) +
                         " result=" + storeEvidence.Result});
                for (const ObjectFullScanEvidence &scanEvidence : storeEvidence.FullScans)
                {
                    std::string scanMessage =
                        "store=" + common::Hex(storeEvidence.Root) +
                        " mapping=" + std::to_string(scanEvidence.MappingId) +
                        " elements_per_chunk=" + std::to_string(scanEvidence.ElementsPerChunk) +
                        " reused=" + std::to_string(scanEvidence.Reused) +
                        " requested_bytes=" + std::to_string(scanEvidence.RequestedBytes) +
                        " object_checks=" + std::to_string(scanEvidence.ObjectChecks) +
                        " capacity=" + std::to_string(scanEvidence.Capacity) +
                        " planned_capacity=" + std::to_string(scanEvidence.PlannedCapacity) +
                        " scan_complete=" + std::to_string(scanEvidence.Complete) +
                        " read_failures=" + std::to_string(scanEvidence.ReadFailures) +
                        " tested=" + std::to_string(scanEvidence.Tested) +
                        " valid=" + std::to_string(scanEvidence.Valid) +
                        " empty=" + std::to_string(scanEvidence.Empty) +
                        " invalid=" + std::to_string(scanEvidence.Invalid) +
                        " invalid_between=" + std::to_string(scanEvidence.InvalidBetweenValid) +
                        " derived=" + std::to_string(scanEvidence.DerivedCount) +
                        " nonempty_extent=" + std::to_string(scanEvidence.NonEmptyExtent) +
                        " gates=" + (scanEvidence.GatesPassed ? "passed" : "failed");
                    if (!scanEvidence.GatesPassed)
                        scanMessage += " gate_failure=" + scanEvidence.GateFailure;
                    result.Diagnostics.push_back(
                        {scanEvidence.GatesPassed ? DiagnosticSeverity::Info : DiagnosticSeverity::Warning,
                         "ANALYSIS_OBJECT_FULL_SCAN", std::move(scanMessage)});
                }
                for (const ObjectHeaderEvidence &headerEvidence : storeEvidence.Headers)
                {
                    result.Diagnostics.push_back(
                        {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_HEADER",
                         "store=" + common::Hex(storeEvidence.Root) +
                             " base=" + common::Hex(headerEvidence.Base) +
                             " objects_offset=" + std::to_string(headerEvidence.ObjectsOffset) +
                             " count=" + std::to_string(headerEvidence.Count) + "@" +
                             std::to_string(headerEvidence.CountOffset) +
                             " count_at_gate=" + std::to_string(headerEvidence.CountAtGate) +
                             " max_chunks=" + std::to_string(headerEvidence.MaxChunks) + "@" +
                             std::to_string(headerEvidence.MaxChunksOffset) +
                             " num_chunks=" + std::to_string(headerEvidence.NumChunks) + "@" +
                             std::to_string(headerEvidence.NumChunksOffset) +
                             " max_elements=" + std::to_string(headerEvidence.MaxElements) + "@" +
                             std::to_string(headerEvidence.MaxElementsOffset) +
                             " capacity=" + std::to_string(headerEvidence.Capacity) +
                             " scan_bytes_left=" + std::to_string(headerEvidence.FullScanBytesLeft) +
                             " object_checks_left=" + std::to_string(headerEvidence.FullScanObjectChecksLeft) +
                             " result=" + ObjectHeaderOutcomeName(headerEvidence.Outcome)});
                }
            }
            if (objectScan.SeedRootsProbed > 0)
            {
                result.Diagnostics.push_back(
                    {DiagnosticSeverity::Info, "ANALYSIS_OBJECT_PROBE",
                     "probed=" + std::to_string(objectScan.SeedRootsProbed) +
                         " chunk_no_storage=" + std::to_string(objectScan.ChunkNoStorage) +
                         " chunk_layout_unresolved=" + std::to_string(objectScan.ChunkLayoutUnresolved) +
                         " chunk_prefix_failed=" + std::to_string(objectScan.ChunkPrefixFailed) +
                         " fixed_layout_unresolved=" + std::to_string(objectScan.FixedLayoutUnresolved) +
                         " fixed_prefix_failed=" + std::to_string(objectScan.FixedPrefixFailed)});
            }

            std::string message = "scanned_bytes=" + std::to_string(objectScan.ScannedBytes) +
                                  " planned_bytes=" + std::to_string(objectScan.PlannedBytes) +
                                  " scan_read_failures=" + std::to_string(objectScan.ScanReadFailures) +
                                  " candidates=" + std::to_string(objectScan.Candidates) +
                                  " discovered_roots=" + std::to_string(objectScan.DiscoveredRoots) +
                                  " storage_roots=" + std::to_string(objectScan.StorageRoots) +
                                  " roots_skipped=" + std::to_string(objectScan.RootsSkipped) +
                                  " seed_roots=" + std::to_string(objectScan.SeedRootsProbed) +
                                  " chunk_stores=" + std::to_string(objectScan.ChunkStores) +
                                  " fixed_stores=" + std::to_string(objectScan.FixedStores) +
                                  " header_candidates=" + std::to_string(objectScan.HeaderCandidates) +
                                  " header_validations=" + std::to_string(objectScan.HeaderValidations) +
                                  " header_overflow_stores=" + std::to_string(objectScan.HeaderOverflowStores) +
                                  " full_scan_budget_hits=" + std::to_string(objectScan.FullScanBudgetHits) +
                                  " full_scans=" + std::to_string(objectScan.FullScanCount) +
                                  " full_scan_requested_bytes=" + std::to_string(objectScan.FullScanRequestedBytes) +
                                  " full_scan_object_checks=" + std::to_string(objectScan.FullScanObjectChecks) +
                                  " storage_mappings=" + std::to_string(objectScan.StorageMappings) +
                                  " header_windows=" + std::to_string(objectScan.HeaderWindows) +
                                  " root_references=" + std::to_string(objectScan.RootReferences) +
                                  " read_operations=" + std::to_string(objectScan.ReadOperations) +
                                  " read_budget_exhausted=" + std::to_string(objectScan.ReadBudgetExhausted) +
                                  " array_read_budget_exhausted=" + std::to_string(objectScan.ObjectArrayReadBudgetExhausted) +
                                  " resource_limit_reached=" + std::to_string(objectScan.ResourceLimitReached) +
                                  " header_validation_incomplete=" + std::to_string(objectScan.HeaderValidationIncomplete) +
                                  " seed_candidates=" + std::to_string(objectScan.SeedCandidates) +
                                  " seeds=" + std::to_string(objectScan.Seeds.size()) +
                                  " seeds_omitted=" + std::to_string(objectScan.SeedsOmitted) +
                                  " contracts=" + std::to_string(objectScan.Contracts.size()) +
                                  " contracts_omitted=" + std::to_string(objectScan.ContractsOmitted) +
                                  " contracts_ambiguous=" + std::to_string(objectScan.ContractsAmbiguous) +
                                  " uobject_layouts=" + std::to_string(objectScan.UObjectLayouts.size()) +
                                  " uobject_layouts_ambiguous=" + std::to_string(objectScan.UObjectLayoutsAmbiguous) +
                                  " structural_reads=" + std::to_string(objectScan.StructuralFieldReads) +
                                  " structural_budget_exhausted=" + std::to_string(objectScan.StructuralBudgetExhausted) +
                                  " structural_validation_incomplete=" + std::to_string(objectScan.StructuralValidationIncomplete) +
                                  " name_evidence=" + std::to_string(!dataNameView.Complete() ? 0 : 1) +
                                  " store_evidence=" + std::to_string(objectScan.StoreEvidence.size()) +
                                  " stores_unlogged=" + std::to_string(objectScan.StoresUnlogged) +
                                  " budget_exhausted=" + std::to_string(objectScan.BudgetExhausted) +
                                  " seed_budget_exhausted=" + std::to_string(objectScan.SeedBudgetExhausted) +
                                  " address_space_changed=" + std::to_string(objectScan.AddressSpaceChanged) +
                                  " array_complete=" + std::to_string(result.Coverage.ObjectArrayScanComplete) +
                                  " complete=" + std::to_string(result.Coverage.ObjectScanComplete);
            if (!objectScan.Error.empty())
                message += " error=" + objectScan.Error;
            result.Diagnostics.push_back(
                {objectScan.Contracts.empty() || !result.Coverage.ObjectScanComplete
                     ? DiagnosticSeverity::Warning
                     : DiagnosticSeverity::Info,
                 objectScan.Contracts.empty() ? "ANALYSIS_OBJECT_SCAN_EMPTY" : "ANALYSIS_OBJECT_SCAN",
                 std::move(message)});
        }

        result.NameStatus = DataDomainStatus(result.NameStores, result.Coverage.NameScanComplete,
                                             nameContractsAmbiguous);
        result.ObjectStatus = DataDomainStatus(result.ObjectArrays, result.Coverage.ObjectArrayScanComplete,
                                               objectContractsAmbiguous);
        result.UObjectStatus = DataDomainStatus(result.UObjectLayouts, result.Coverage.ObjectScanComplete,
                                                objectContractsAmbiguous || uobjectLayoutsAmbiguous);
        const bool anyValidated = result.NameStatus == AnalysisStatus::Validated ||
                                  result.ObjectStatus == AnalysisStatus::Validated ||
                                  result.UObjectStatus == AnalysisStatus::Validated;
        const bool allValidated = result.NameStatus == AnalysisStatus::Validated &&
                                  result.ObjectStatus == AnalysisStatus::Validated &&
                                  result.UObjectStatus == AnalysisStatus::Validated;
        const bool anyObserved = result.NameStatus == AnalysisStatus::Observed ||
                                 result.ObjectStatus == AnalysisStatus::Observed ||
                                 result.UObjectStatus == AnalysisStatus::Observed;
        const bool anyAmbiguous = result.NameStatus == AnalysisStatus::Ambiguous ||
                                  result.ObjectStatus == AnalysisStatus::Ambiguous ||
                                  result.UObjectStatus == AnalysisStatus::Ambiguous;
        const bool anyPartial = result.NameStatus == AnalysisStatus::Partial ||
                                result.ObjectStatus == AnalysisStatus::Partial ||
                                result.UObjectStatus == AnalysisStatus::Partial;
        if (allValidated)
        {
            result.Status = AnalysisStatus::Complete;
            result.Reason = "all-domains-validated";
        }
        else if (anyValidated || anyPartial || (anyObserved && anyAmbiguous))
        {
            result.Status = AnalysisStatus::Partial;
            result.Reason = "domain-evidence-incomplete";
        }
        else if (anyObserved)
        {
            result.Status = AnalysisStatus::Observed;
            result.Reason = "domain-contracts-observed";
        }
        else if (anyAmbiguous)
        {
            result.Status = AnalysisStatus::Ambiguous;
            result.Reason = "domain-contracts-ambiguous";
        }
        else if (imageHeaderReadable)
        {
            result.Status = AnalysisStatus::Unsupported;
            result.Reason = "no-domain-contracts";
        }

        if (result.AddressSpaceChanged || memory_.AddressSpaceGeneration() != addressSpaceGeneration)
        {
            result.AddressSpaceChanged = true;
            result.Status = AnalysisStatus::Partial;
            result.Reason = "address-space-changed";
            result.Diagnostics.push_back({DiagnosticSeverity::Warning, "ANALYSIS_ADDRESS_SPACE_CHANGED",
                                          "Address-space generation changed during analysis; proposals are invalidated."});
        }

        result.Coverage.Complete = imageHeaderReadable && result.Coverage.ObjectScanComplete &&
                                   result.Coverage.NameScanComplete && result.Coverage.CodeScanComplete &&
                                   !result.AddressSpaceChanged;
        return result;
    }
} // namespace nextdumper::analysis
