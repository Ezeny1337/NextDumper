#include "nextdumper/reflection/ObjectSerialDiscovery.hpp"
#include "RuntimeFieldPlanner.hpp"
#include "RuntimeReadSupport.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <utility>

#include "nextdumper/ue/ObjectModelReader.hpp"
#include "nextdumper/ue/StorageLayout.hpp"

namespace nextdumper::reflection
{
    namespace
    {
        using Limits = binding::ObjectSerialDiscoveryLimits;
        using detail::Add;
        using detail::Offset;
        using detail::RuntimeField;
        using detail::RuntimeFieldPlanner;

        struct ReferenceSample
        {
            binding::ObjectSerialSample observation;
            int32_t ownerIndex = -1;
            uintptr_t ownerClass = 0;
            uintptr_t expectedType = 0;
            uintptr_t expectedRepresentedType = 0;
        };

        struct Coverage
        {
            std::set<int32_t> targets, serials;
            std::set<uintptr_t> owners;

            void Record(const binding::ObjectSerialSample &sample)
            {
                targets.insert(sample.targetIndex);
                serials.insert(sample.serial);
                owners.insert(sample.owner);
            }
        };

        struct ClassPlan
        {
            // RuntimeFieldPlanner 在本轮扫描期间持有各类的字段向量
            std::vector<std::pair<const RuntimeField *, int32_t>> fields;
            size_t matchingOwners = 0;
            size_t referenceReads = 0;
        };

        bool Matches(const binding::ObjectSerialSample &sample, int32_t offset)
        {
            return std::find(sample.matchingOffsets.begin(), sample.matchingOffsets.end(), offset) !=
                   sample.matchingOffsets.end();
        }

        bool Qualifies(const binding::ObjectSerialCandidate &candidate)
        {
            return candidate.targets >= Limits::kMinDiscoveryTargets &&
                   candidate.distinctSerials >= Limits::kMinDiscoveryTargets && candidate.owners >= Limits::kMinOwners;
        }

        class Discovery
        {
        public:
            Discovery(memory::IMemorySource &memory, const binding::RuntimeBinding &binding,
                      const ue::EngineSchema &schema, const ir::ReflectionIR &reflection)
                : memory_(memory), binding_(binding), nameSize_(schema.fname.size), generation_(memory.AddressSpaceGeneration()),
                  capture_(memory), objects_(capture_, binding, schema), fields_(reflection, true) {}

            binding::ObjectSerialEvidence Run()
            {
                if (binding_.objects.itemSerialOffset >= 0)
                {
                    result_.status = "explicit-layout";
                    result_.selectedOffset = binding_.objects.itemSerialOffset;
                    return result_;
                }
                if (!binding_.IsValid() || !objects_.Initialize())
                {
                    result_.status = "object-model-unavailable";
                    return Finish();
                }
                result_.objectSlots = objects_.Count();
                result_.itemBytes = static_cast<int32_t>(
                    std::min<size_t>(static_cast<size_t>(binding_.objects.itemStride), Limits::kMaxItemBytes));
                for (int32_t offset = 0; offset <= result_.itemBytes - 4; offset += 4)
                {
                    // 打包指针同样由一个完整的地址宽度字读取，不能把其中的位误认成 serial
                    if (offset < static_cast<int64_t>(binding_.objects.itemObjectOffset) +
                                     static_cast<int64_t>(sizeof(uintptr_t)) &&
                        offset + 4 > binding_.objects.itemObjectOffset)
                        continue;
                    result_.candidates.push_back({offset, 0, 0, 0});
                }
                if (result_.candidates.empty())
                {
                    result_.status = "no-item-candidates";
                    return Finish();
                }

                Scan();
                for (const auto &[reason, count] : fields_.Skipped())
                    result_.skipped[reason] += count;
                result_.stableTargets = stable_.targets.size();
                result_.stableOwners = stable_.owners.size();
                result_.stableDistinctSerials = stable_.serials.size();
                Coverage matching;
                for (const auto &sample : samples_)
                    matching.Record(sample.observation);
                result_.matchingSamples = samples_.size();
                result_.matchingTargets = matching.targets.size();
                result_.matchingOwners = matching.owners.size();
                result_.matchingDistinctSerials = matching.serials.size();
                Score(result_.candidates);
                Select();
                ExportSamples();
                return Finish();
            }

        private:
            binding::ObjectSerialEvidence Finish()
            {
                result_.generationBefore = generation_;
                result_.generationAfter = memory_.AddressSpaceGeneration();
                result_.generationStatus = result_.generationAfter == generation_ ? "stable" : "changed";
                if (result_.generationAfter != generation_)
                {
                    result_.status = "address-space-changed";
                    result_.selectedOffset = -1;
                }
                return std::move(result_);
            }

            void ExportSamples()
            {
                const size_t matchingLimit = Limits::kMaxDiagnosticSamples - rejected_.size() - unmatched_.size();
                std::set<uintptr_t> owners, references;
                for (const bool newOwnerOnly : {true, false})
                {
                    for (const auto &sample : samples_)
                    {
                        if (result_.samples.size() == matchingLimit)
                            break;
                        const auto &observation = sample.observation;
                        if (observation.matchingOffsets.empty() || (newOwnerOnly && !owners.insert(observation.owner).second))
                            continue;
                        if (references.insert(observation.reference).second)
                            result_.samples.push_back(observation);
                    }
                }
                result_.samples.insert(result_.samples.end(), unmatched_.begin(), unmatched_.end());
                result_.samples.insert(result_.samples.end(), rejected_.begin(), rejected_.end());
            }

            bool ShouldStop() const
            {
                return result_.referenceReads >= Limits::kMaxReferenceReads ||
                       samples_.size() >= Limits::kMaxTargetSamples || memory_.AddressSpaceGeneration() != generation_;
            }

            bool Reject(ReferenceSample &sample, const char *reason)
            {
                ++result_.skipped[reason];
                sample.observation.status = reason;
                sample.observation.target = 0;
                sample.observation.item = 0;
                sample.observation.itemBytes.clear();
                sample.observation.matchingOffsets.clear();
                const auto previous = std::find_if(rejected_.begin(), rejected_.end(), [reason](const auto &value)
                                                   { return value.status == reason; });
                if (previous != rejected_.end())
                {
                    if (!sample.observation.confirmation || previous->confirmation)
                        return false;
                    rejected_.erase(previous);
                }
                KeepDiagnostic(rejected_, sample.observation, Limits::kMaxRejectedDiagnosticSamples);
                return false;
            }

            static void KeepDiagnostic(std::vector<binding::ObjectSerialSample> &samples,
                                       const binding::ObjectSerialSample &sample, size_t limit)
            {
                if (samples.size() == limit)
                {
                    if (!sample.confirmation || samples.back().confirmation)
                        return;
                    samples.pop_back();
                }
                samples.insert(sample.confirmation ? samples.begin() : samples.end(), sample);
            }

            bool HasExpectedType(uintptr_t classAddress, uintptr_t expected) const
            {
                if (!expected)
                {
                    const auto *type = fields_.Type(classAddress);
                    return type && type->kind == ir::TypeKind::Class;
                }
                std::set<uintptr_t> visited;
                for (size_t depth = 0; classAddress && depth < 64 && visited.insert(classAddress).second; ++depth)
                {
                    if (classAddress == expected)
                        return true;
                    const auto *type = fields_.Type(classAddress);
                    if (!type)
                        break;
                    classAddress = type->superAddress;
                }
                return false;
            }

            bool Snapshot(ReferenceSample &sample)
            {
                const auto expectedTarget = std::exchange(sample.observation.target, 0);
                const auto expectedItem = std::exchange(sample.observation.item, 0);
                sample.observation.matchingOffsets.clear();
                sample.observation.itemBytes.clear();
                if (memory_.AddressSpaceGeneration() != generation_)
                    return Reject(sample, "address-space-changed");
                if (sample.observation.confirmation)
                    ++result_.confirmationReads;
                capture_.Reset();
                {
                    memory::CaptureObservationScope observing(capture_);
                    const auto owner = objects_.Objects().ReadObject(sample.ownerIndex);
                    const auto ownerIndex = objects_.InternalIndex(sample.observation.owner);
                    const auto ownerClass = objects_.Class(sample.observation.owner);
                    const auto flags = objects_.Flags(sample.observation.owner);
                    std::array<int32_t, 2> pair{};
                    if (!owner.IsValid() || owner.address != sample.observation.owner ||
                        !ownerIndex || *ownerIndex != sample.ownerIndex || !ownerClass ||
                        *ownerClass != sample.ownerClass || !flags ||
                        (*flags & (ue::kRFUnavailableDefinition | ue::kRFClassDefaultObject)) != 0 ||
                        !capture_.ReadBytes(sample.observation.reference, pair.data(), sizeof(pair)).Ok() ||
                        pair[0] != sample.observation.targetIndex || pair[1] != sample.observation.serial)
                    {
                        return Reject(sample, "reference-owner-changed-or-unreadable");
                    }
                    const auto target = objects_.Objects().ReadObject(pair[0]);
                    const auto targetIndex = target.IsValid() ? objects_.InternalIndex(target.address) : std::nullopt;
                    const auto targetClass = target.IsValid() ? objects_.Class(target.address) : std::nullopt;
                    const auto *representedType = target.IsValid() ? fields_.Type(target.address) : nullptr;
                    if (!target.IsValid() || !targetIndex || *targetIndex != pair[0] || !targetClass ||
                        !HasExpectedType(*targetClass, sample.expectedType) ||
                        (sample.expectedRepresentedType != 0 &&
                         (!representedType || representedType->kind != ir::TypeKind::Class ||
                          !HasExpectedType(target.address, sample.expectedRepresentedType))) ||
                        (expectedTarget && target.address != expectedTarget) ||
                        target.readAddress < static_cast<uintptr_t>(binding_.objects.itemObjectOffset))
                    {
                        return Reject(sample, "target-index-type-or-address-unavailable");
                    }
                    sample.observation.target = target.address;
                    sample.observation.item = target.readAddress - static_cast<uintptr_t>(binding_.objects.itemObjectOffset);
                    if (expectedItem && sample.observation.item != expectedItem)
                        return Reject(sample, "target-item-address-changed");
                    sample.observation.itemBytes.resize(static_cast<size_t>(result_.itemBytes));
                    if (!capture_.ReadBytes(sample.observation.item, sample.observation.itemBytes.data(),
                                            sample.observation.itemBytes.size())
                             .Ok())
                    {
                        return Reject(sample, "target-item-unreadable");
                    }
                }
                const auto validation = capture_.Validate();
                if (!validation.Stable() || validation.limitExceeded || validation.readFailures != 0 ||
                    memory_.AddressSpaceGeneration() != generation_)
                {
                    return Reject(sample, "unstable-reference-or-item");
                }
                sample.observation.status = "stable-reference-and-item";
                for (const auto &candidate : result_.candidates)
                {
                    int32_t value = 0;
                    std::memcpy(&value, sample.observation.itemBytes.data() + candidate.offset, sizeof(value));
                    if (value == sample.observation.serial)
                        sample.observation.matchingOffsets.push_back(candidate.offset);
                }
                return true;
            }

            std::optional<int32_t> LocalPairOffset(const ir::PropertyIR &property)
            {
                const auto &type = property.type;
                const auto &layout = type.valueStorage;
                if (type.kind == ir::PropertyKind::SoftClass &&
                    (type.referencedObject == 0 || type.secondaryObject == 0))
                {
                    ++result_.skipped["soft-class-constraints-unresolved"];
                    return std::nullopt;
                }
                // 布局交集可能只保留本地索引对，无法排除同尺寸的远程对象形态
                const auto layouts = ue::ValueStorageCandidates(type, sizeof(uintptr_t), nameSize_);
                if ((layout && Offset(*layout, "RemoteObjectId") >= 0) ||
                    std::any_of(layouts.begin(), layouts.end(), [](const auto &candidate)
                                { return Offset(candidate, "RemoteObjectId") >= 0; }))
                {
                    ++result_.skipped["reference-remote-object-candidate"];
                    return std::nullopt;
                }
                if (!layout || layouts.empty() || layout->size != type.elementSize ||
                    type.elementSize != property.elementSize || type.elementSize < 8)
                {
                    ++result_.skipped["reference-layout-unsupported"];
                    return std::nullopt;
                }
                const int32_t weak = Offset(*layout, "ObjectIndex");
                if (weak < 0 || weak > type.elementSize - 8 || Offset(*layout, "ObjectSerialNumber") != weak + 4 ||
                    std::any_of(layouts.begin(), layouts.end(), [weak](const auto &candidate)
                                { return Offset(candidate, "ObjectIndex") != weak ||
                                         Offset(candidate, "ObjectSerialNumber") != weak + 4; }))
                {
                    ++result_.skipped["reference-pair-offset-unavailable"];
                    return std::nullopt;
                }
                return weak;
            }

            void ReadField(int32_t index, uintptr_t object, uintptr_t classAddress, const RuntimeField &field, int32_t weak)
            {
                const auto &type = field.property->type;
                const auto address = Add(object, field.offset);
                const auto pairAddress = address ? Add(*address, static_cast<uint32_t>(weak)) : std::nullopt;
                if (!pairAddress)
                {
                    ++result_.skipped["reference-address-overflow"];
                    return;
                }
                ReferenceSample sample;
                sample.ownerIndex = index;
                sample.ownerClass = classAddress;
                if (type.kind == ir::PropertyKind::Delegate)
                    sample.expectedType = 0;
                else if (type.kind == ir::PropertyKind::SoftClass)
                {
                    sample.expectedType = type.secondaryObject;
                    sample.expectedRepresentedType = type.referencedObject;
                }
                else
                    sample.expectedType = type.referencedObject;
                sample.observation.owner = object;
                sample.observation.reference = *pairAddress;
                sample.observation.path = field.path;
                std::array<int32_t, 2> pair{};
                ++result_.referenceReads;
                if (!memory_.ReadFreshBytes(*pairAddress, pair.data(), sizeof(pair)).Ok())
                {
                    Reject(sample, "reference-unreadable");
                    return;
                }
                sample.observation.targetIndex = pair[0];
                sample.observation.serial = pair[1];
                if ((pair[0] == -1 || pair[0] == 0) && pair[1] == 0)
                {
                    Reject(sample, "null-reference");
                    return;
                }
                ++result_.nonNullReferences;
                if (pair[0] < 0 || pair[0] >= result_.objectSlots || pair[1] <= 0)
                {
                    Reject(sample, "invalid-reference-pair");
                    return;
                }
                const auto seen = targetOwners_.find(pair[0]);
                if (seen != targetOwners_.end() &&
                    (seen->second.contains(object) || seen->second.size() >= Limits::kMaxSamplesPerTarget))
                {
                    ++result_.skipped["duplicate-owner-or-target-budget"];
                    return;
                }
                if (!Snapshot(sample))
                    return;
                stable_.Record(sample.observation);
                if (sample.observation.matchingOffsets.empty())
                {
                    ++result_.unmatchedSamples;
                    KeepDiagnostic(unmatched_, sample.observation, Limits::kMaxUnmatchedDiagnosticSamples);
                    return;
                }
                targetOwners_[pair[0]].insert(object);
                samples_.push_back(std::move(sample));
            }

            void ScanOwner(int32_t index, uintptr_t object, uintptr_t classAddress, ClassPlan &plan)
            {
                if (plan.fields.empty())
                {
                    ++result_.skipped["owner-without-supported-fields"];
                    return;
                }
                if (plan.matchingOwners >= Limits::kMaxOwnersPerClass)
                {
                    ++result_.skipped["owner-per-class-budget"];
                    return;
                }
                const size_t samplesBefore = samples_.size();
                const size_t readsBefore = result_.referenceReads;
                const size_t remaining = Limits::kMaxReferenceReadsPerClass - plan.referenceReads;
                for (const auto &[field, weak] : plan.fields)
                {
                    if (ShouldStop())
                        break;
                    if (result_.referenceReads - readsBefore >= remaining)
                    {
                        ++result_.skipped["reference-read-per-class-budget"];
                        break;
                    }
                    if (samples_.size() - samplesBefore >= Limits::kMaxSamplesPerOwner)
                    {
                        ++result_.skipped["target-sample-per-owner-budget"];
                        break;
                    }
                    ReadField(index, object, classAddress, *field, weak);
                }
                if (result_.referenceReads != readsBefore)
                {
                    ++result_.referenceOwnerSlots;
                    if (plan.referenceReads == 0)
                        ++result_.referenceClasses;
                    plan.referenceReads += result_.referenceReads - readsBefore;
                }
                if (samples_.size() != samplesBefore)
                    ++plan.matchingOwners;
            }

            void Scan()
            {
                constexpr size_t windowSize = ue::ObjectStoreReader::kReadWindowSize;
                const size_t totalWindows = (static_cast<size_t>(result_.objectSlots) + windowSize - 1) / windowSize;
                const size_t windows = std::min(totalWindows, Limits::kMaxWindows);
                std::map<uintptr_t, ClassPlan> plans;
                std::array<ue::ObjectReadResult, windowSize> objects{};
                for (size_t step = 0; step < windows; ++step)
                {
                    if (ShouldStop())
                        break;
                    // 首尾交替的均匀窗口覆盖整个对象表，独立于对象分配顺序和游戏类型
                    const size_t bucket = step % 2 == 0 ? windows - 1 - step / 2 : step / 2;
                    const size_t window = windows == 1 ? 0 : bucket * (totalWindows - 1) / (windows - 1);
                    const int32_t first = static_cast<int32_t>(window * windowSize);
                    const size_t count = std::min(windowSize, static_cast<size_t>(result_.objectSlots - first));
                    if (!objects_.Objects().ReadObjects(first, {objects.data(), count}, true))
                        throw std::runtime_error("Object serial scan batch contract failed");
                    for (size_t at = 0; at < count; ++at)
                    {
                        if (ShouldStop())
                            break;
                        ++result_.scannedSlots;
                        const auto &object = objects[at];
                        if (!object.IsValid())
                        {
                            ++result_.skipped["object-slot:" + std::string(ue::ObjectReadStatusName(object.status))];
                            continue;
                        }
                        const auto classAddress = objects_.Class(object.address, true);
                        if (!classAddress)
                        {
                            ++result_.skipped["owner-class-unavailable"];
                            continue;
                        }
                        const auto flags = objects_.Flags(object.address);
                        if (!flags || (*flags & (ue::kRFUnavailableDefinition | ue::kRFClassDefaultObject)) != 0)
                        {
                            ++result_.skipped["owner-not-ready-or-class-default"];
                            continue;
                        }
                        const auto [entry, inserted] = plans.try_emplace(*classAddress);
                        auto &plan = entry->second;
                        if (inserted)
                        {
                            for (const auto &field : fields_.Fields(*classAddress))
                                if (const auto weak = LocalPairOffset(*field.property))
                                    plan.fields.emplace_back(&field, *weak);
                        }
                        ScanOwner(first + static_cast<int32_t>(at), object.address, *classAddress, plan);
                    }
                }
                result_.scanComplete = result_.scannedSlots == static_cast<size_t>(result_.objectSlots);
                if (result_.referenceReads == Limits::kMaxReferenceReads)
                    ++result_.skipped["reference-read-budget"];
                if (samples_.size() == Limits::kMaxTargetSamples)
                    ++result_.skipped["target-sample-budget"];
                if (!result_.scanComplete && windows < totalWindows)
                    ++result_.skipped["object-window-budget"];
                if (static_cast<size_t>(binding_.objects.itemStride) > Limits::kMaxItemBytes)
                    ++result_.skipped["item-prefix-budget"];
            }

            void Score(std::vector<binding::ObjectSerialCandidate> &candidates) const
            {
                for (auto &candidate : candidates)
                {
                    Coverage coverage;
                    for (const auto &sample : samples_)
                        if (Matches(sample.observation, candidate.offset))
                            coverage.Record(sample.observation);
                    candidate.targets = coverage.targets.size();
                    candidate.distinctSerials = coverage.serials.size();
                    candidate.owners = coverage.owners.size();
                }
            }

            void Select()
            {
                if (memory_.AddressSpaceGeneration() != generation_)
                {
                    result_.status = "address-space-changed";
                    return;
                }
                std::vector<int32_t> qualified;
                for (const auto &candidate : result_.candidates)
                    if (Qualifies(candidate))
                        qualified.push_back(candidate.offset);
                if (qualified.size() != 1)
                {
                    result_.status = qualified.empty() ? (result_.nonNullReferences == 0 ? "no-non-null-references"
                                                                                         : "insufficient-correlated-targets")
                                                       : "ambiguous-offsets";
                    return;
                }
                const int32_t selected = qualified.front();
                result_.confirmationOffset = selected;
                Coverage validated;
                // 所有匹配样本都重读并参与排歧，选中偏移只计两轮均命中的证据
                for (auto &sample : samples_)
                {
                    auto &observation = sample.observation;
                    const bool supported = Matches(observation, selected);
                    observation.confirmation = true;
                    const bool stable = Snapshot(sample);
                    if (supported && stable && Matches(observation, selected))
                        validated.Record(observation);
                    else if (supported)
                        ++result_.skipped["confirmation-changed-or-unmatched"];
                    if (stable && observation.matchingOffsets.empty())
                        KeepDiagnostic(unmatched_, observation, Limits::kMaxUnmatchedDiagnosticSamples);
                }
                result_.validatedTargets = validated.targets.size();
                result_.validatedOwners = validated.owners.size();
                result_.validatedDistinctSerials = validated.serials.size();
                result_.confirmationCandidates = result_.candidates;
                Score(result_.confirmationCandidates);
                if (memory_.AddressSpaceGeneration() != generation_)
                {
                    result_.status = "address-space-changed";
                    return;
                }
                const auto boundary = objects_.RefreshObjectCount();
                result_.boundaryStatus = boundary.reason;
                result_.boundarySlots = boundary.count;
                if (memory_.AddressSpaceGeneration() != generation_)
                    result_.status = "address-space-changed";
                else if (!boundary.valid)
                {
                    result_.status = "object-store-changed-or-unreadable";
                    ++result_.skipped["object-boundary:" + boundary.reason];
                }
                else if (std::any_of(result_.confirmationCandidates.begin(), result_.confirmationCandidates.end(),
                                     [selected](const auto &candidate)
                                     { return candidate.offset != selected && Qualifies(candidate); }))
                    result_.status = "ambiguous-offsets";
                else if (result_.validatedTargets < Limits::kMinValidatedTargets ||
                         result_.validatedDistinctSerials < Limits::kMinValidatedTargets ||
                         result_.validatedOwners < Limits::kMinOwners)
                    result_.status = "insufficient-confirmed-targets";
                else
                {
                    result_.status = "validated";
                    result_.selectedOffset = selected;
                }
            }

            memory::IMemorySource &memory_;
            const binding::RuntimeBinding &binding_;
            int32_t nameSize_ = 0;
            uint64_t generation_ = 0;
            memory::CaptureMemorySource capture_;
            ue::ObjectModelReader objects_;
            RuntimeFieldPlanner fields_;
            binding::ObjectSerialEvidence result_;
            Coverage stable_;
            std::map<int32_t, std::set<uintptr_t>> targetOwners_;
            std::vector<ReferenceSample> samples_;
            std::vector<binding::ObjectSerialSample> unmatched_;
            std::vector<binding::ObjectSerialSample> rejected_;
        };
    } // namespace

    binding::ObjectSerialEvidence DiscoverObjectSerial(memory::IMemorySource &memory,
                                                       const binding::RuntimeBinding &binding,
                                                       const ue::EngineSchema &schema,
                                                       const ir::ReflectionIR &reflection)
    {
        return Discovery(memory, binding, schema, reflection).Run();
    }
} // namespace nextdumper::reflection
