#include "ProbeContext.hpp"

#include <array>
#include <cstring>
#include <set>
#include <unordered_set>
#include <vector>

#include "nextdumper/common/Hex.hpp"

namespace nextdumper::ue::schema_probe
{
    using ::nextdumper::common::Hex;

    bool SchemaProbeContext::ResolveStructSchema(EngineSchema &schema, SchemaResolutionReport &report) const
    {
        const auto guid = FindObjectByName(schema, names_.guidStruct);
        const auto color = FindObjectByName(schema, names_.colorStruct);
        const auto vector = FindObjectByName(schema, names_.vectorStruct);
        if (!guid || !color || !vector)
        {
            report.failures.push_back("reflection samples unavailable: Guid=" + std::string(guid ? "yes" : "no") +
                                      " Color=" + std::string(color ? "yes" : "no") +
                                      " Vector=" + std::string(vector ? "yes" : "no"));
            return false;
        }

        // FVector 的大小由 FLargeWorldCoordinatesReal 决定，而该类型受构建配置影响不能只根据 UE 主版本决定
        // 优先尝试 profile 的预期值，同时保留另一种 ABI变体，避免把 LWC 当成版本事实
        const std::array<int32_t, 2> vectorSizes = schema.features.largeWorldCoordinates
                                                       ? std::array<int32_t, 2>{0x18, 0x0C}
                                                       : std::array<int32_t, 2>{0x0C, 0x18};
        struct StructSizeCandidate
        {
            int32_t offset = -1;
            int32_t vectorSize = 0;
        };
        std::vector<StructSizeCandidate> sizeCandidates;
        for (int32_t offset = 0; offset <= 0x100 - 4; offset += 4)
        {
            for (const int32_t vectorSize : vectorSizes)
            {
                const std::array<std::pair<uintptr_t, int32_t>, 3> knownSizes = {
                    std::pair{*guid, 0x10}, std::pair{*color, 0x04}, std::pair{*vector, vectorSize}};
                bool matches = true;
                for (const auto &[object, expected] : knownSizes)
                {
                    int32_t actual = 0;
                    const auto address = Add(object, offset);
                    if (!address || !memory_.Read(*address, actual) || actual != expected)
                    {
                        matches = false;
                        break;
                    }
                }
                if (matches)
                    sizeCandidates.push_back({offset, vectorSize});
            }
        }
        if (!sizeCandidates.empty())
        {
            if (sizeCandidates.size() > 1)
            {
                report.ambiguous = true;
                report.failures.push_back("UStruct::PropertiesSize candidates are ambiguous across FVector layouts; candidates=" +
                                          std::to_string(sizeCandidates.size()));
                return false;
            }
            schema.ustruct.propertiesSizeOffset = sizeCandidates.front().offset;
            schema.features.largeWorldCoordinates = sizeCandidates.front().vectorSize == 0x18;
            report.evidence.push_back("resolved UStruct::PropertiesSize; offset=" +
                                      std::to_string(schema.ustruct.propertiesSizeOffset) +
                                      " guid_size=16 color_size=4 vector_size=" +
                                      std::to_string(sizeCandidates.front().vectorSize) +
                                      " candidates=" + std::to_string(sizeCandidates.size()));
        }
        if (schema.ustruct.propertiesSizeOffset < 0)
        {
            report.failures.push_back("UStruct::PropertiesSize was not resolved from Guid/Color/Vector size variants");
            return false;
        }

        schema.ustruct.minAlignment = -1;
        schema.ustruct.minAlignmentWidth = 0;
        schema.ustruct.minAlignmentState = SchemaCapabilityState::Unknown;
        if (sizeCandidates.size() == 1)
        {
            const int32_t alignmentOffset = sizeCandidates.front().offset + 4;
            const std::array<std::pair<uintptr_t, int32_t>, 3> alignmentSamples = {
                std::pair{*guid, 16}, std::pair{*color, 4},
                std::pair{*vector, sizeCandidates.front().vectorSize}};
            bool allReadable = true;
            bool allPlausible = true;
            std::string evidence = "UStruct MinAlignment observation: offset=" + std::to_string(alignmentOffset) +
                                   " width=unknown samples=";
            for (size_t index = 0; index < alignmentSamples.size(); ++index)
            {
                const auto &[object, size] = alignmentSamples[index];
                const auto address = Add(object, alignmentOffset);
                std::array<uint8_t, 4> bytes{};
                const auto read = address
                                      ? memory_.ReadFreshBytes(*address, bytes.data(), bytes.size())
                                      : ::nextdumper::memory::ReadResult{
                                            ::nextdumper::memory::ReadError::InvalidArgument, 0, bytes.size(), 0};
                uint16_t shortValue = 0;
                uint32_t longValue = 0;
                if (read.Ok())
                {
                    std::memcpy(&shortValue, bytes.data(), sizeof(shortValue));
                    std::memcpy(&longValue, bytes.data(), sizeof(longValue));
                }
                const auto plausible = [size](uint32_t value)
                { return value > 0 && value <= static_cast<uint32_t>(size) && (value & (value - 1)) == 0; };
                allReadable = allReadable && read.Ok();
                allPlausible = allPlausible && read.Ok() && plausible(shortValue) && plausible(longValue) &&
                               shortValue == longValue;
                if (index != 0)
                    evidence += ",";
                evidence += Hex(object) + "/" + std::to_string(size) + "/" +
                            (read.Ok() ? std::to_string(longValue) : "unreadable") + "/" +
                            std::to_string(static_cast<int>(read.error)) + "/" + std::to_string(read.transferred);
            }
            report.evidence.push_back(evidence + " all_readable=" + std::to_string(allReadable) +
                                      " small_value_consensus=" + std::to_string(allPlausible));
            if (allReadable && allPlausible)
            {
                schema.ustruct.minAlignment = alignmentOffset;
                schema.ustruct.minAlignmentState = SchemaCapabilityState::Observed;
                report.evidence.push_back("resolved UStruct::MinAlignment offset=" + std::to_string(alignmentOffset) +
                                          " state=" + SchemaCapabilityStateName(schema.ustruct.minAlignmentState) +
                                          " width=" + std::to_string(schema.ustruct.minAlignmentWidth));
            }
            else
                report.evidence.push_back("UStruct::MinAlignment remains unknown; required independent width evidence is unavailable");
        }

        const auto structObject = FindObjectByName(schema, names_.structClass);
        const auto fieldObject = FindObjectByName(schema, names_.fieldClass);
        if (structObject && fieldObject &&
            FindPointerField(*structObject, *fieldObject, static_cast<int32_t>(sizeof(uintptr_t)), 0x100, schema.ustruct.superStruct))
        {
            report.evidence.push_back("resolved UStruct::SuperStruct from Struct -> Field relation; PropertiesSize offset=" +
                                      std::to_string(schema.ustruct.propertiesSizeOffset));
        }
        else
        {
            report.failures.push_back("UStruct::SuperStruct was not resolved");
            return false;
        }

        schema.ustruct.children = -1;
        schema.ustruct.childProperties = -1;
        schema.ustruct.structBaseChain = -1;
        schema.ustruct.structBaseChainState = SchemaCapabilityState::Unknown;

        ObjectModelReader model(memory_, binding_, schema);
        if (!model.Initialize())
        {
            report.evidence.push_back("UStruct::StructBaseChain remains unknown; object model initialization failed");
            schema.validation.structs = true;
            report.evidence.push_back(schema.features.useFProperty ? "FProperty struct schema selected" : "UProperty struct schema selected");
            return true;
        }
        struct BaseChainSample
        {
            uintptr_t address = 0;
            std::string name;
            std::vector<uintptr_t> chain;
        };
        std::vector<BaseChainSample> chainSamples;
        const uint64_t baseChainGeneration = memory_.AddressSpaceGeneration();
        std::unordered_set<uintptr_t> uniqueStructs;
        for (const std::string &name : {names_.structClass, names_.classClass, std::string("ScriptStruct"),
                                        names_.guidStruct, names_.colorStruct, names_.vectorStruct})
        {
            const auto object = FindObjectByName(schema, name);
            if (!object || !uniqueStructs.insert(*object).second)
                continue;
            const auto objectClass = model.ClassName(*object);
            if (!objectClass || (*objectClass != "Class" && *objectClass != "ScriptStruct"))
                continue;
            BaseChainSample sample;
            sample.address = *object;
            sample.name = name;
            std::unordered_set<uintptr_t> visited;
            uintptr_t current = *object;
            bool completeChain = true;
            for (size_t depth = 0; current != 0 && depth < 64; ++depth)
            {
                if (!visited.insert(current).second)
                {
                    completeChain = false;
                    break;
                }
                sample.chain.push_back(current);
                const auto superAddress = Add(current, schema.ustruct.superStruct);
                uintptr_t super = 0;
                if (!superAddress || !memory_.ReadFreshBytes(*superAddress, &super, sizeof(super)).Ok())
                {
                    completeChain = false;
                    break;
                }
                if (super != 0 && !model.Name(super))
                {
                    completeChain = false;
                    break;
                }
                current = super;
                if (current == 0)
                    break;
                if (depth == 63)
                    completeChain = false;
            }
            if (completeChain && sample.chain.size() >= 2)
                chainSamples.push_back(std::move(sample));
        }
        size_t runtimeSamples = 0;
        for (const auto &object : session_.Objects(schema))
        {
            if (runtimeSamples >= 32)
                break;
            if ((object.className != "Class" && object.className != "ScriptStruct") ||
                (object.flags & kRFIncompleteLoad) != 0 || !uniqueStructs.insert(object.address).second)
                continue;
            BaseChainSample sample;
            sample.address = object.address;
            sample.name = object.name;
            std::unordered_set<uintptr_t> visited;
            uintptr_t current = object.address;
            bool completeChain = true;
            for (size_t depth = 0; current != 0 && depth < 64; ++depth)
            {
                if (!visited.insert(current).second)
                {
                    completeChain = false;
                    break;
                }
                sample.chain.push_back(current);
                const auto superAddress = Add(current, schema.ustruct.superStruct);
                uintptr_t super = 0;
                if (!superAddress || !memory_.ReadFreshBytes(*superAddress, &super, sizeof(super)).Ok())
                {
                    completeChain = false;
                    break;
                }
                if (super != 0 && !model.Name(super))
                {
                    completeChain = false;
                    break;
                }
                current = super;
                if (current == 0)
                    break;
                if (depth == 63)
                    completeChain = false;
            }
            if (completeChain && sample.chain.size() >= 2)
            {
                chainSamples.push_back(std::move(sample));
                ++runtimeSamples;
            }
        }

        std::vector<std::pair<int32_t, std::set<size_t>>> matchingOffsets;
        const int32_t pointerWidth = static_cast<int32_t>(sizeof(uintptr_t));
        const int32_t beginOffset = schema.uobject.outer >= 0 && schema.uobject.outer <= INT32_MAX - pointerWidth
                                        ? schema.uobject.outer + pointerWidth
                                        : -1;
        const int32_t endExclusive = schema.ustruct.superStruct;
        for (int32_t offset = beginOffset; offset >= 0 &&
                                           offset <= std::min(0x100 - pointerWidth - static_cast<int32_t>(sizeof(int32_t)),
                                                              endExclusive - pointerWidth - static_cast<int32_t>(sizeof(int32_t)));
             offset += pointerWidth)
        {
            std::set<size_t> matchedSamples;
            for (size_t sampleIndex = 0; sampleIndex < chainSamples.size(); ++sampleIndex)
            {
                const BaseChainSample &sample = chainSamples[sampleIndex];
                const auto arrayAddress = Add(sample.address, offset);
                const auto countAddress = Add(sample.address, offset + pointerWidth);
                uintptr_t array = 0;
                int32_t count = -1;
                if (!arrayAddress || !countAddress ||
                    !memory_.ReadFreshBytes(*arrayAddress, &array, sizeof(array)).Ok() ||
                    !memory_.ReadFreshBytes(*countAddress, &count, sizeof(count)).Ok() ||
                    count != static_cast<int32_t>(sample.chain.size() - 1) || array == 0)
                    continue;
                bool matches = true;
                for (size_t index = 0; index < sample.chain.size(); ++index)
                {
                    const size_t reverseIndex = sample.chain.size() - index - 1;
                    const uintptr_t base = sample.chain[reverseIndex];
                    if (base > UINTPTR_MAX - static_cast<uintptr_t>(offset))
                    {
                        matches = false;
                        break;
                    }
                    const uintptr_t expected = base + static_cast<uintptr_t>(offset);
                    if (index > UINTPTR_MAX / static_cast<size_t>(pointerWidth) ||
                        array > UINTPTR_MAX - index * static_cast<size_t>(pointerWidth))
                    {
                        matches = false;
                        break;
                    }
                    uintptr_t observed = 0;
                    const uintptr_t slot = array + index * static_cast<size_t>(pointerWidth);
                    if (!memory_.ReadFreshBytes(slot, &observed, sizeof(observed)).Ok() || observed != expected)
                    {
                        matches = false;
                        break;
                    }
                }
                if (matches)
                {
                    uintptr_t arrayAfter = 0;
                    int32_t countAfter = -1;
                    if (!memory_.ReadFreshBytes(*arrayAddress, &arrayAfter, sizeof(arrayAfter)).Ok() ||
                        !memory_.ReadFreshBytes(*countAddress, &countAfter, sizeof(countAfter)).Ok() ||
                        arrayAfter != array || countAfter != count)
                        matches = false;
                }
                if (matches)
                    matchedSamples.insert(sampleIndex);
            }
            if (!matchedSamples.empty())
                matchingOffsets.emplace_back(offset, std::move(matchedSamples));
        }
        if (memory_.AddressSpaceGeneration() == baseChainGeneration && matchingOffsets.size() == 1)
        {
            const auto &[offset, matches] = matchingOffsets.front();
            std::set<size_t> depths;
            for (const size_t sampleIndex : matches)
                depths.insert(chainSamples[sampleIndex].chain.size());
            schema.ustruct.structBaseChain = offset;
            schema.ustruct.structBaseChainState = matches.size() >= 2 && depths.size() >= 2 &&
                                                          !session_.indexLimited && !session_.indexReadFailed
                                                      ? SchemaCapabilityState::Validated
                                                      : SchemaCapabilityState::Observed;
            report.evidence.push_back("UStruct::StructBaseChain candidate offset=" + std::to_string(offset) +
                                      " matching_owners=" + std::to_string(matches.size()) +
                                      " distinct_depths=" + std::to_string(depths.size()) +
                                      " object_index_limited=" + std::to_string(session_.indexLimited) +
                                      " object_index_read_failed=" + std::to_string(session_.indexReadFailed) +
                                      " state=" + SchemaCapabilityStateName(schema.ustruct.structBaseChainState));
        }
        else
            report.evidence.push_back("UStruct::StructBaseChain remains unknown; matching_offsets=" +
                                      std::to_string(matchingOffsets.size()) +
                                      " chain_samples=" + std::to_string(chainSamples.size()) +
                                      " address_space_changed=" +
                                      std::to_string(memory_.AddressSpaceGeneration() != baseChainGeneration));
        schema.validation.structs = true;
        report.evidence.push_back(schema.features.useFProperty ? "FProperty struct schema selected" : "UProperty struct schema selected");
        return true;
    }
} // namespace nextdumper::ue::schema_probe
