#include "ProbeContext.hpp"
#include "nextdumper/common/Hex.hpp"
#include "nextdumper/ue/FunctionSemantics.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace nextdumper::ue::schema_probe
{
    using ::nextdumper::common::Hex;

    bool SchemaProbeContext::ResolveFunctionSchema(EngineSchema &schema, SchemaResolutionReport &report) const
    {
        if (!bootstrap_ || !bootstrap_->IsValid())
        {
            report.failures.push_back("schema bootstrap unavailable for function schema");
            return false;
        }
        NameStoreReader names(memory_, binding_.nameRoot.address, binding_.names, binding_.decode,
                              schema.fname, schema.features);

        const auto readObjectName = [&](uintptr_t object)
        { return ReadObjectName(memory_, binding_, schema, names, object); };

        struct FunctionSample
        {
            uintptr_t address = 0;
            FieldKind kind = FieldKind::Unknown;
            std::string className;
            std::string name;
            uint32_t objectFlags = 0;
            bool parameterChainValid = false;
            ProbeSampleState parameterChainState = ProbeSampleState::NotObserved;
            FieldChainStatus chainStatus = FieldChainStatus::Empty;
            std::vector<PropertyMetadata> properties;
        };

        std::vector<FunctionSample> functions;
        ObjectModelReader model(memory_, binding_, schema);
        if (!model.Initialize())
        {
            report.failures.push_back("object model could not be initialized for UFunction parameter validation");
            return false;
        }
        size_t excludedDefaultObjects = 0;
        size_t excludedLoadingObjects = 0;
        size_t functionObjects = 0;
        std::unordered_map<std::string, size_t> classSampleCounts;
        const auto sampleLimitFor = [](const std::string &className)
        {
            return NormalizeRuntimeFieldName(className) == "Function" ? size_t{48} : size_t{16};
        };
        for (const auto &object : session_.Objects(schema))
        {
            if (functions.size() >= 96)
                break;
            const FieldKind kind = FieldKindFromRuntimeName(object.className, false);
            if (!IsFunctionFieldKind(kind))
                continue;
            ++functionObjects;
            // CDO 属于 UFunction 的实例，但它们并不是已被链接的函数定义
            // 采样资格不可依赖于候选的 FunctionFlags 偏移量
            const uint32_t objectFlags = object.flags;
            if ((objectFlags & kRFClassDefaultObject) != 0)
            {
                ++excludedDefaultObjects;
                if (excludedDefaultObjects <= 8)
                    report.evidence.push_back("excluded UFunction CDO address=" + Hex(object.address) +
                                              " class=" + object.className + " object_flags=" + std::to_string(objectFlags));
                continue;
            }
            if ((objectFlags & kRFIncompleteLoad) != 0)
            {
                ++excludedLoadingObjects;
                continue;
            }
            const size_t limit = sampleLimitFor(object.className);
            if (classSampleCounts[object.className] >= limit)
                continue;
            ++classSampleCounts[object.className];
            functions.push_back(FunctionSample{object.address,
                                               kind,
                                               object.className,
                                               object.name,
                                               objectFlags,
                                               false,
                                               ProbeSampleState::NotObserved,
                                               FieldChainStatus::Empty,
                                               {}});
        }
        report.probeLimited = session_.indexLimited;
        const std::string sampleSummary = " samples=" + std::to_string(functions.size()) +
                                          " excluded_cdo=" + std::to_string(excludedDefaultObjects) +
                                          " excluded_loading=" + std::to_string(excludedLoadingObjects) +
                                          " index_limited=" + std::to_string(session_.indexLimited);
        report.evidence.push_back("UFunction sample eligibility;" + sampleSummary);
        report.evidence.push_back("UFunction cdo ratio: function_objects=" + std::to_string(functionObjects) +
                                  " excluded_cdo=" + std::to_string(excludedDefaultObjects) +
                                  " objects=" + std::to_string(session_.Objects(schema).size()) +
                                  " index_limited=" + std::to_string(session_.indexLimited));
        {
            constexpr size_t kFlagProbeObjects = 256;
            std::vector<uintptr_t> probeAddresses;
            for (const auto &object : session_.Objects(schema))
            {
                if (probeAddresses.size() >= kFlagProbeObjects)
                    break;
                if (!IsFunctionFieldKind(FieldKindFromRuntimeName(object.className, false)))
                    continue;
                probeAddresses.push_back(object.address);
            }
            std::string probe;
            for (int32_t offset = 8; offset <= 0x30 && !probeAddresses.empty(); offset += 4)
            {
                size_t flagged = 0;
                for (const uintptr_t address : probeAddresses)
                {
                    const auto at = Add(address, offset);
                    uint32_t value = 0;
                    if (at && memory_.Read(*at, value) && (value & kRFClassDefaultObject) != 0)
                        ++flagged;
                }
                probe += " @" + std::to_string(offset) + "=" +
                         std::to_string(flagged * 100 / probeAddresses.size()) + "%";
            }
            if (!probe.empty())
                report.evidence.push_back("UFunction flags offset probe (cdo rate per offset, objects=" +
                                          std::to_string(probeAddresses.size()) + "):" + probe);
        }
        if (functions.size() < 2)
        {
            report.failures.push_back("not enough UFunction definition samples;" + sampleSummary);
            return false;
        }

        // 通过两个函数对象解析 UField::Next
        // 下一个指针（Next）可能为空，因此在可用时，应利用前两个链表条目中的字段名称来进行解析
        const int32_t nextStart = schema.uobject.outer >= 0
                                      ? schema.uobject.outer + static_cast<int32_t>(sizeof(uintptr_t))
                                      : 0x20;
        for (int32_t offset = nextStart; offset <= 0x100 && schema.ufield.next < 0; offset += 4)
        {
            size_t readable = 0;
            size_t named = 0;
            for (const FunctionSample &sample : functions)
            {
                uintptr_t next = 0;
                const auto address = Add(sample.address, offset);
                if (!address || !memory_.Read(*address, next))
                    continue;
                if (next == 0)
                {
                    ++readable;
                    continue;
                }
                const auto nextName = Add(next, schema.uobject.name);
                if (!IsReadablePointer(memory_, next) || !nextName || !memory_.IsReadable(*nextName, sizeof(int32_t)))
                    continue;
                ++readable;
                if (readObjectName(next))
                    ++named;
            }
            if (readable == functions.size() && named > 0)
                schema.ufield.next = offset;
        }
        if (schema.ufield.next < 0)
        {
            report.failures.push_back("UField::Next was not resolved from UFunction samples; scan_start=" +
                                      std::to_string(nextStart));
            return false;
        }

        // 记录每个函数的参数字段形状
        // 基于 UObject 的字段与 FField 采用不同的 UStruct 属性链表
        // 当前的生效链表是根据已验证的字段系统候选方案动态选择的，而非依赖版本标签
        const int32_t inputChildrenOffset = schema.ustruct.children;
        const int32_t propertyChainOffset = schema.features.useFProperty ? schema.ustruct.childProperties
                                                                         : inputChildrenOffset;
        report.evidence.push_back("UFunction children input bootstrap_children=" + std::to_string(inputChildrenOffset) +
                                  " parameter_source=" + (schema.features.useFProperty ? "child-properties" : "children") +
                                  " parameter_chain_offset=" + std::to_string(propertyChainOffset) +
                                  " next=" + std::to_string(schema.ufield.next));
        const auto readParameterChain = [&](FunctionSample &sample)
        {
            const auto firstAddress = Add(sample.address, propertyChainOffset);
            uintptr_t current = 0;
            if (!firstAddress || !memory_.Read(*firstAddress, current))
            {
                sample.parameterChainState = ProbeSampleState::Unreadable;
                return;
            }

            if (current == 0)
            {
                sample.parameterChainValid = true;
                sample.parameterChainState = ProbeSampleState::SemanticMatch;
                sample.chainStatus = FieldChainStatus::Empty;
                return;
            }

            const FieldChainResult chain = model.FieldsWithStatus(current, 256);
            sample.chainStatus = chain.status;
            bool valid = chain.Complete();
            for (const FieldMetadata &field : chain.fields)
            {
                if (schema.features.useFProperty &&
                    (!field.ownerIsUObject || field.ownerAddress == 0 || field.ownerAddress != sample.address))
                {
                    valid = false;
                    sample.parameterChainState = ProbeSampleState::SemanticMismatch;
                    break;
                }
                if (!IsPropertyFieldKind(field.kind))
                    continue;
                PropertyMetadata property;
                static_cast<FieldMetadata &>(property) = field;
                const auto read = [&](int32_t offset, auto &value)
                {
                    const auto address = Add(field.address, offset);
                    return address && memory_.Read(*address, value);
                };
                if (!read(schema.property.arrayDim, property.arrayDim) || !read(schema.property.elementSize, property.elementSize) ||
                    !read(schema.property.propertyFlags, property.flags) || !read(schema.property.offsetInternal, property.offset) ||
                    property.arrayDim <= 0 || property.elementSize <= 0 || property.offset < 0)
                {
                    valid = false;
                    sample.parameterChainState = ProbeSampleState::SemanticMismatch;
                    break;
                }
                sample.properties.push_back(std::move(property));
            }
            sample.parameterChainValid = valid && chain.Complete();
            if (sample.parameterChainValid)
                sample.parameterChainState = ProbeSampleState::SemanticMatch;
            else if (sample.parameterChainState == ProbeSampleState::NotObserved)
                sample.parameterChainState = ProbeSampleState::Unreadable;
        };
        for (FunctionSample &sample : functions)
        {
            readParameterChain(sample);
            if (sample.chainStatus == FieldChainStatus::LimitExceeded)
            {
                report.sampleTruncated = true;
                report.searchComplete = false;
            }
        }
        size_t reportedInvalidChains = 0;
        for (const FunctionSample &sample : functions)
        {
            if (!sample.parameterChainValid)
                report.evidenceComplete = false;
            if (!sample.parameterChainValid && reportedInvalidChains < 8)
            {
                report.evidence.push_back("UFunction parameter chain rejected address=" + Hex(sample.address) +
                                          " function=" + sample.name + " class=" + sample.className +
                                          " chain_status=" + std::to_string(static_cast<int>(sample.chainStatus)) +
                                          " sample_state=" + std::to_string(static_cast<int>(sample.parameterChainState)));
                ++reportedInvalidChains;
            }
        }

        // UE 按以下顺序声明 UFunction 自身字段：
        //
        //   EFunctionFlags FunctionFlags;
        //   uint8         NumParms;
        //   uint16        ParmsSize;
        // ReturnValueOffset 在 Link() 中初始化为 MAX_uint16，只有带返回值的函数才改写它
        constexpr uint16_t kReturnFlagDefault = 0xFFFFu;
        constexpr uint32_t kFunctionFlagEvidenceMask =
            0x00000040u | // FUNC_Net
            0x00000200u | // FUNC_Exec
            0x00000400u | // FUNC_Native
            0x00000800u | // FUNC_Event
            0x00010000u | // FUNC_MulticastDelegate
            0x00020000u | // FUNC_Public
            0x00040000u | // FUNC_Private
            0x00080000u | // FUNC_Protected
            0x00100000u | // FUNC_Delegate
            0x00400000u | // FUNC_HasOutParms
            0x04000000u | // FUNC_BlueprintCallable
            0x08000000u;  // FUNC_BlueprintEvent

        const auto isPlausibleFunctionFlags = [&](uint32_t flags)
        {
            return flags != 0 && flags != 0xCDCDCDCDu &&
                   (flags & kFunctionFlagEvidenceMask) != 0;
        };
        const auto isPlausibleParameterShape = [](uint8_t numParams, uint16_t paramSize)
        {
            // 有参数的函数必须预留参数存储空间，没有参数的函数不能声明一个任意的非零大小
            return (numParams == 0 && paramSize == 0) ||
                   (numParams != 0 && paramSize != 0);
        };

        // PropertiesSize 是字段偏移，而不是 sizeof(UStruct)
        // 这里只把它用作下界锚点，后面的参数链一致性检查才是候选字段的语义验证
        const int32_t pointerSize = static_cast<int32_t>(sizeof(uintptr_t));
        int32_t functionDataStart = schema.ustruct.propertiesSizeOffset >= 0
                                        ? schema.ustruct.propertiesSizeOffset + static_cast<int32_t>(sizeof(int32_t))
                                        : 0;
        functionDataStart = (functionDataStart + 3) & ~3;

        // UFunction::Func 紧跟在固定的参数字段之后，且其前方可能会存在可选的 Event-Graph 或 Live-Coding 成员
        // 将此结构保留为一组源码兼容的偏移量增量布局族，并由可执行指针证据在运行时选择生效的变体
        const std::vector<int32_t> nativeFunctionDeltas =
            pointerSize == 4
                ? std::vector<int32_t>{0x14, 0x1C, 0x20, 0x28}
                : std::vector<int32_t>{0x18, 0x20, 0x28, 0x30, 0x38};

        struct FunctionObservation
        {
            bool readable = false;
            bool flagsPlausible = false;
            uint32_t flags = 0;
            uint8_t numParams = 0;
            uint16_t paramSize = 0;
            uint16_t returnOffset = 0;
            FunctionParameterSummary summary;
            bool shapeMatches = false;
            bool returnMatches = false;
        };
        struct HeaderFieldOffsets
        {
            int32_t count = 4;
            int32_t size = 6;
            int32_t returnOffset = 8;
        };
        struct FunctionCandidate
        {
            int32_t offset = -1;
            HeaderFieldOffsets fields;
            size_t headerReadable = 0;
            size_t headerReadFailures = 0;
            size_t flagHits = 0;
            size_t shapeHits = 0;
            size_t returnHits = 0;
            size_t flagFailures = 0;
            size_t shapeFailures = 0;
            size_t returnFailures = 0;
            size_t countMismatches = 0;
            size_t sizeMismatches = 0;
            size_t returnMismatches = 0;
            size_t bothMismatches = 0;
            size_t invalidShapes = 0;
            size_t parameterizedSamples = 0;
            size_t returningSamples = 0;
            std::vector<FunctionObservation> observations;
        };
        FunctionCandidate best;
        FunctionCandidate bestObserved;
        struct HeaderScanEntry
        {
            int32_t offset = -1;
            size_t flagHits = 0;
            size_t shapeHits = 0;
            size_t zeroShapes = 0;
            size_t nonzeroShapes = 0;
        };
        std::vector<HeaderScanEntry> headerScan;
        size_t equivalentHeaderCandidates = 0;
        size_t parameterChainSamples = 0;
        for (const FunctionSample &sample : functions)
            parameterChainSamples += sample.parameterChainValid ? 1u : 0u;
        for (const auto &[className, count] : classSampleCounts)
            report.evidence.push_back("UFunction sample class=" + className + " count=" + std::to_string(count));

        const size_t minimumHeaderSamples = std::max<size_t>(4, parameterChainSamples / 2);

        const auto betterHeaderCandidate = [](const FunctionCandidate &left, const FunctionCandidate &right)
        {
            if (left.shapeHits != right.shapeHits)
                return left.shapeHits > right.shapeHits;
            if (left.flagHits != right.flagHits)
                return left.flagHits > right.flagHits;
            if (left.returnHits != right.returnHits)
                return left.returnHits > right.returnHits;
            if (left.invalidShapes != right.invalidShapes)
                return left.invalidShapes < right.invalidShapes;
            if (left.bothMismatches != right.bothMismatches)
                return left.bothMismatches < right.bothMismatches;
            if (left.countMismatches != right.countMismatches)
                return left.countMismatches < right.countMismatches;
            if (left.sizeMismatches != right.sizeMismatches)
                return left.sizeMismatches < right.sizeMismatches;
            if (left.headerReadable != right.headerReadable)
                return left.headerReadable > right.headerReadable;
            return false;
        };
        const auto isHardValidHeaderCandidate = [&](const FunctionCandidate &candidate)
        {
            return candidate.offset >= 0 && candidate.headerReadable >= minimumHeaderSamples &&
                   candidate.flagHits == candidate.headerReadable &&
                   candidate.shapeHits == candidate.headerReadable &&
                   candidate.returnHits == candidate.headerReadable &&
                   candidate.invalidShapes == 0 && candidate.countMismatches == 0 &&
                   candidate.sizeMismatches == 0 && candidate.bothMismatches == 0 &&
                   candidate.returnMismatches == 0;
        };
        // 原始 UE 的 UFunction 是 FunctionFlags 紧跟 uint8 NumParms、uint16 ParmsSize、uint16 ReturnValueOffset
        // 厂商可能把这几个字段整体搬走，因此把字段相对 flags 的偏移参数化，失败时用参数语义重新定位后再评一次
        // 用参数语义定位 NumParms / ParmsSize / ReturnValueOffset 相对 flags 的偏移
        // 判据全部来自已独立验证的 summary：count 与 paramEnd 必须同时命中
        // returnOffset 必须与读值一致（无返回值时为 MAX_uint16）
        const auto relocateHeaderFields = [&](int32_t offset, const FunctionCandidate &base)
            -> std::optional<HeaderFieldOffsets>
        {
            constexpr int32_t kLookBack = 16;
            constexpr int32_t kLookAhead = 16;
            constexpr int32_t kSpan = kLookBack + kLookAhead;
            if (offset < kLookBack)
                return std::nullopt;
            struct Window
            {
                std::array<uint8_t, kSpan> bytes{};
                size_t count = 0;
                int32_t paramEnd = 0;
                bool returnRequired = false;
                int32_t returnValue = -1;
                bool usable = false;
            };
            std::vector<Window> windows(functions.size());
            size_t constraints = 0;
            for (size_t index = 0; index < functions.size(); ++index)
            {
                const FunctionSample &sample = functions[index];
                if (!sample.parameterChainValid)
                    continue;
                const FunctionObservation &observation = base.observations[index];
                if (!observation.readable || !observation.flagsPlausible)
                    continue;
                const FunctionParameterSummary &summary = observation.summary;
                if (!summary.valid || summary.count > 0xFF || summary.paramEnd < 0 || summary.paramEnd > 0xFFFF)
                    continue;
                Window &window = windows[index];
                const auto address = Add(sample.address, offset - kLookBack);
                if (!address || !memory_.ReadBytes(*address, window.bytes.data(), window.bytes.size()).Ok())
                    continue;
                window.count = summary.count;
                window.paramEnd = summary.paramEnd;
                window.returnRequired = true;
                window.returnValue = summary.returnOffset;
                window.usable = true;
                ++constraints;
            }
            if (constraints == 0)
                return std::nullopt;
            const auto overlaps = [](int32_t left, int32_t leftSize, int32_t right, int32_t rightSize)
            {
                const int64_t leftEnd = static_cast<int64_t>(left) + leftSize;
                const int64_t rightEnd = static_cast<int64_t>(right) + rightSize;
                return static_cast<int64_t>(left) < rightEnd && static_cast<int64_t>(right) < leftEnd;
            };
            // 先在二维网格上解 count/size，再对唯一解单独求 return 位置
            size_t bestPairMatches = 0;
            std::vector<std::pair<int32_t, int32_t>> bestPairDeltas;
            for (int32_t countDelta = -kLookBack; countDelta < kLookAhead; ++countDelta)
            {
                for (int32_t sizeDelta = -kLookBack; sizeDelta + 1 < kLookAhead; ++sizeDelta)
                {
                    const int32_t countOffset = offset + countDelta;
                    const int32_t sizeOffset = offset + sizeDelta;
                    if (overlaps(offset, 4, countOffset, 1) || overlaps(offset, 4, sizeOffset, 2) ||
                        overlaps(countOffset, 1, sizeOffset, 2))
                        continue;
                    const int32_t countAt = countDelta + kLookBack;
                    const int32_t sizeAt = sizeDelta + kLookBack;
                    size_t matches = 0;
                    for (const Window &window : windows)
                    {
                        if (!window.usable)
                            continue;
                        const uint8_t countValue = window.bytes[static_cast<size_t>(countAt)];
                        const uint16_t sizeValue = static_cast<uint16_t>(
                            window.bytes[static_cast<size_t>(sizeAt)] |
                            (window.bytes[static_cast<size_t>(sizeAt) + 1] << 8));
                        if (countValue == window.count && sizeValue == window.paramEnd)
                            ++matches;
                    }
                    if (matches > bestPairMatches)
                    {
                        bestPairMatches = matches;
                        bestPairDeltas.clear();
                        bestPairDeltas.emplace_back(countDelta, sizeDelta);
                    }
                    else if (matches == bestPairMatches && matches != 0)
                        bestPairDeltas.emplace_back(countDelta, sizeDelta);
                }
            }
            // 只接受覆盖全部约束的唯一解，避免退化样本或同分布局决定字段身份
            if (bestPairMatches != constraints || bestPairDeltas.size() != 1)
                return std::nullopt;
            size_t bestReturnMatches = 0;
            std::vector<int32_t> bestReturnDeltas;
            for (int32_t returnDelta = -kLookBack; returnDelta + 1 < kLookAhead; ++returnDelta)
            {
                const int32_t returnOffset = offset + returnDelta;
                const int32_t countOffset = offset + bestPairDeltas.front().first;
                const int32_t sizeOffset = offset + bestPairDeltas.front().second;
                if (overlaps(offset, 4, returnOffset, 2) ||
                    overlaps(countOffset, 1, returnOffset, 2) || overlaps(sizeOffset, 2, returnOffset, 2))
                    continue;
                const int32_t returnAt = returnDelta + kLookBack;
                size_t matches = 0;
                for (const Window &window : windows)
                {
                    if (!window.usable)
                        continue;
                    const uint16_t returnValue = static_cast<uint16_t>(
                        window.bytes[static_cast<size_t>(returnAt)] |
                        (window.bytes[static_cast<size_t>(returnAt) + 1] << 8));
                    const uint16_t expectedReturn = window.returnValue >= 0
                                                        ? static_cast<uint16_t>(window.returnValue)
                                                        : kReturnFlagDefault;
                    if (returnValue == expectedReturn)
                        ++matches;
                }
                if (matches > bestReturnMatches)
                {
                    bestReturnMatches = matches;
                    bestReturnDeltas.clear();
                    bestReturnDeltas.push_back(returnDelta);
                }
                else if (matches == bestReturnMatches && matches != 0)
                    bestReturnDeltas.push_back(returnDelta);
            }
            if (bestReturnMatches != constraints || bestReturnDeltas.size() != 1)
                return std::nullopt;
            HeaderFieldOffsets fields;
            fields.count = bestPairDeltas.front().first;
            fields.size = bestPairDeltas.front().second;
            fields.returnOffset = bestReturnDeltas.front();
            return fields;
        };
        const auto scoreCandidate = [&](int32_t offset, const HeaderFieldOffsets &fields)
        {
            FunctionCandidate candidate;
            candidate.offset = offset;
            candidate.fields = fields;
            candidate.observations.resize(functions.size());
            for (size_t index = 0; index < functions.size(); ++index)
            {
                const FunctionSample &sample = functions[index];
                if (!sample.parameterChainValid)
                    continue;

                FunctionObservation &observation = candidate.observations[index];
                const auto flagsAddress = Add(sample.address, offset);
                std::array<uint8_t, 10> header{};
                if (!flagsAddress || !memory_.ReadBytes(*flagsAddress, header.data(), header.size()).Ok())
                {
                    ++candidate.headerReadFailures;
                    continue;
                }
                observation.readable = true;
                std::memcpy(&observation.flags, header.data(), sizeof(observation.flags));
                observation.numParams = header[4];
                std::memcpy(&observation.paramSize, header.data() + 6, sizeof(observation.paramSize));
                std::memcpy(&observation.returnOffset, header.data() + 8, sizeof(observation.returnOffset));
                const uint32_t flags = observation.flags;
                uint8_t numParams = observation.numParams;
                uint16_t paramSize = observation.paramSize;
                uint16_t returnOffsetValue = observation.returnOffset;
                if (fields.count != 4 || fields.size != 6 || fields.returnOffset != 8)
                {
                    // 非默认布局：分别读取三个字段，而不是从固定的 10 字节头里取
                    const auto countAddress = Add(sample.address, offset + fields.count);
                    const auto sizeAddress = Add(sample.address, offset + fields.size);
                    const auto returnAddress = Add(sample.address, offset + fields.returnOffset);
                    if (!countAddress || !sizeAddress || !returnAddress ||
                        !memory_.ReadBytes(*countAddress, &numParams, sizeof(numParams)).Ok() ||
                        !memory_.ReadBytes(*sizeAddress, &paramSize, sizeof(paramSize)).Ok() ||
                        !memory_.ReadBytes(*returnAddress, &returnOffsetValue, sizeof(returnOffsetValue)).Ok())
                    {
                        ++candidate.headerReadFailures;
                        --candidate.headerReadable;
                        continue;
                    }
                    observation.numParams = numParams;
                    observation.paramSize = paramSize;
                    observation.returnOffset = returnOffsetValue;
                }
                observation.flagsPlausible = isPlausibleFunctionFlags(flags);
                observation.summary = AnalyzeFunctionParameters(
                    sample.properties, flags, schema.features.functionDefaultsContinueAfterInitializer);
                ++candidate.headerReadable;
                if (!observation.flagsPlausible)
                {
                    ++candidate.flagFailures;
                    continue;
                }

                ++candidate.flagHits;
                const FunctionParameterSummary &summary = observation.summary;
                const bool countMatches = summary.valid && summary.count <= 0xFF && numParams == summary.count;
                const bool sizeMatches = summary.valid && summary.paramEnd >= 0 &&
                                         summary.paramEnd <= 0xFFFF && paramSize == summary.paramEnd;
                if (!isPlausibleParameterShape(numParams, paramSize))
                {
                    ++candidate.invalidShapes;
                    ++candidate.shapeFailures;
                }
                else if (countMatches && sizeMatches)
                {
                    observation.shapeMatches = true;
                    ++candidate.shapeHits;
                    candidate.parameterizedSamples += summary.count != 0 ? 1u : 0u;
                    candidate.returningSamples += summary.returnOffset >= 0 ? 1u : 0u;
                }
                else if (!countMatches && !sizeMatches)
                {
                    ++candidate.bothMismatches;
                    ++candidate.shapeFailures;
                }
                else if (!countMatches)
                {
                    ++candidate.countMismatches;
                    ++candidate.shapeFailures;
                }
                else
                {
                    ++candidate.sizeMismatches;
                    ++candidate.shapeFailures;
                }

                const uint16_t expectedReturnOffset = summary.returnOffset >= 0
                                                          ? static_cast<uint16_t>(summary.returnOffset)
                                                          : std::numeric_limits<uint16_t>::max();
                observation.returnMatches = summary.valid && observation.returnOffset == expectedReturnOffset;
                if (observation.returnMatches)
                    ++candidate.returnHits;
                else
                {
                    ++candidate.returnMismatches;
                    ++candidate.returnFailures;
                }
            }
            return candidate;
        };

        for (int32_t offset = functionDataStart; offset <= 0x200; offset += 4)
        {
            const FunctionCandidate base = scoreCandidate(offset, HeaderFieldOffsets{});
            FunctionCandidate candidate = base;
            const auto sameHeaderEvidence = [](const FunctionCandidate &left, const FunctionCandidate &right)
            {
                return left.headerReadable == right.headerReadable && left.shapeHits == right.shapeHits &&
                       left.flagHits == right.flagHits &&
                       left.returnHits == right.returnHits && left.invalidShapes == right.invalidShapes &&
                       left.bothMismatches == right.bothMismatches &&
                       left.countMismatches == right.countMismatches &&
                       left.sizeMismatches == right.sizeMismatches &&
                       left.returnMismatches == right.returnMismatches;
            };
            {
                HeaderScanEntry entry;
                entry.offset = offset;
                entry.flagHits = candidate.flagHits;
                entry.shapeHits = candidate.shapeHits;
                for (const FunctionObservation &observation : candidate.observations)
                {
                    if (!observation.readable)
                        continue;
                    if (observation.numParams == 0 && observation.paramSize == 0)
                        ++entry.zeroShapes;
                    else
                        ++entry.nonzeroShapes;
                }
                headerScan.push_back(entry);
            }
            if (candidate.flagHits >= minimumHeaderSamples || candidate.shapeHits >= minimumHeaderSamples)
                report.evidence.push_back("UFunction header candidate offset=" + std::to_string(offset) +
                                          " readable=" + std::to_string(candidate.headerReadable) +
                                          " flags=" + std::to_string(candidate.flagHits) +
                                          " shapes=" + std::to_string(candidate.shapeHits) +
                                          " returns=" + std::to_string(candidate.returnHits) +
                                          " parameterized=" + std::to_string(candidate.parameterizedSamples) +
                                          " returning=" + std::to_string(candidate.returningSamples) +
                                          " hard_valid=" + std::to_string(isHardValidHeaderCandidate(candidate)));
            if (bestObserved.offset < 0 || betterHeaderCandidate(candidate, bestObserved))
                bestObserved = candidate;

            if (!isHardValidHeaderCandidate(candidate))
            {
                // flags 位置可能正确，只是 NumParms/ParmsSize/ReturnValueOffset 不在官方声明的 +4/+6/+8
                // 用参数语义（已独立验证）重新定位后再评一次
                // 只对 flags 命中达到门槛的候选执行
                if (candidate.flagHits < minimumHeaderSamples)
                {
                    ++report.rejectedCandidates;
                    continue;
                }
                const auto relocation = relocateHeaderFields(offset, base);
                if (relocation.has_value())
                {
                    const FunctionCandidate rescored = scoreCandidate(offset, *relocation);
                    report.evidence.push_back("UFunction header fields relocated at flags_offset=" +
                                              std::to_string(offset) +
                                              " count_delta=" + std::to_string(relocation->count) +
                                              " size_delta=" + std::to_string(relocation->size) +
                                              " return_delta=" + std::to_string(relocation->returnOffset) +
                                              " hard_valid=" + std::to_string(isHardValidHeaderCandidate(rescored)));
                    if (isHardValidHeaderCandidate(rescored))
                    {
                        candidate = rescored;
                        if (best.offset < 0 || betterHeaderCandidate(candidate, best))
                        {
                            best = candidate;
                            equivalentHeaderCandidates = 1;
                        }
                        else if (sameHeaderEvidence(candidate, best))
                            ++equivalentHeaderCandidates;
                        continue;
                    }
                }
                ++report.rejectedCandidates;
                continue;
            }

            if (best.offset < 0 || betterHeaderCandidate(candidate, best))
            {
                best = candidate;
                equivalentHeaderCandidates = 1;
            }
            else if (sameHeaderEvidence(candidate, best))
                ++equivalentHeaderCandidates;
        }

        const FunctionCandidate &diagnosticCandidate = best.offset >= 0 ? best : bestObserved;
        const bool parameterSemanticsComplete = isHardValidHeaderCandidate(best);
        const std::string candidateSummary = " selected_flags=" + std::to_string(diagnosticCandidate.flagHits) +
                                             " header_readable=" + std::to_string(diagnosticCandidate.headerReadable) +
                                             " selected_header_read_failures=" + std::to_string(diagnosticCandidate.headerReadFailures) +
                                             " flag_failures=" + std::to_string(diagnosticCandidate.flagFailures) +
                                             " selected_shapes=" + std::to_string(diagnosticCandidate.shapeHits) +
                                             " selected_returns=" + std::to_string(diagnosticCandidate.returnHits) +
                                             " parameterized_samples=" + std::to_string(diagnosticCandidate.parameterizedSamples) +
                                             " returning_samples=" + std::to_string(diagnosticCandidate.returningSamples) +
                                             " selected_offset=" + std::to_string(diagnosticCandidate.offset) +
                                             " hard_valid=" + std::to_string(isHardValidHeaderCandidate(best)) +
                                             " parameter_chain_offset=" + std::to_string(propertyChainOffset) +
                                             " parameter_semantics=" +
                                             std::string(parameterSemanticsComplete ? "complete" : "partial") +
                                             " property_flags_offset=" + std::to_string(schema.property.propertyFlags) +
                                             sampleSummary;
        if (!parameterSemanticsComplete)
        {
            report.evidence.push_back("UFunction structural layout found but parameter semantics were incomplete;" +
                                      candidateSummary + " count_mismatch=" +
                                      std::to_string(diagnosticCandidate.countMismatches) + " size_mismatch=" +
                                      std::to_string(diagnosticCandidate.sizeMismatches) + " both_mismatch=" +
                                      std::to_string(diagnosticCandidate.bothMismatches) + " invalid_shape=" +
                                      std::to_string(diagnosticCandidate.invalidShapes) + " return_mismatch=" +
                                      std::to_string(diagnosticCandidate.returnMismatches));
            {
                constexpr size_t kRawHeaderSamples = 3;
                std::string raw;
                size_t captured = 0;
                for (size_t index = 0; index < functions.size() && captured < kRawHeaderSamples; ++index)
                {
                    const FunctionSample &sample = functions[index];
                    if (!sample.parameterChainValid || diagnosticCandidate.offset < 0)
                        continue;
                    const auto address = Add(sample.address, diagnosticCandidate.offset);
                    std::array<uint8_t, 10> header{};
                    if (!address || !memory_.ReadBytes(*address, header.data(), header.size()).Ok())
                        continue;
                    raw += " s" + std::to_string(captured) + "=" + Hex(sample.address) + ":";
                    for (const uint8_t byte : header)
                        raw += Hex(static_cast<uint64_t>(byte)).substr(2);
                    ++captured;
                }
                if (!raw.empty())
                    report.evidence.push_back("UFunction header raw bytes at selected offset " +
                                              std::to_string(diagnosticCandidate.offset) + ":" + raw);
            }
            {
                std::vector<HeaderScanEntry> ranked = headerScan;
                std::sort(ranked.begin(), ranked.end(), [](const HeaderScanEntry &left, const HeaderScanEntry &right)
                          { return left.nonzeroShapes > right.nonzeroShapes; });
                std::string scan;
                size_t scanned = 0;
                for (const HeaderScanEntry &entry : ranked)
                {
                    if (scanned++ >= 10)
                        break;
                    scan += " @off" + std::to_string(entry.offset) +
                            "=flags" + std::to_string(entry.flagHits) +
                            "/shape" + std::to_string(entry.shapeHits) +
                            "/nonzero" + std::to_string(entry.nonzeroShapes) +
                            "/zero" + std::to_string(entry.zeroShapes);
                }
                if (!scan.empty())
                    report.evidence.push_back("UFunction header offset scan (top nonzero):" + scan);
            }
            {
                constexpr int32_t kWindowBytes = 56;
                constexpr int32_t kReverseBytes = 32;
                const int32_t baseOffset = diagnosticCandidate.offset;
                struct HeaderWindow
                {
                    std::array<uint8_t, kReverseBytes> before{};
                    std::array<uint8_t, kWindowBytes> bytes{};
                    size_t count = 0;
                    int32_t paramEnd = 0;
                    bool usable = false;
                };
                std::vector<HeaderWindow> windows(functions.size());
                for (size_t index = 0; index < functions.size(); ++index)
                {
                    HeaderWindow &window = windows[index];
                    const FunctionSample &sample = functions[index];
                    if (!sample.parameterChainValid || baseOffset < kReverseBytes)
                        continue;
                    const FunctionObservation &observation = diagnosticCandidate.observations[index];
                    if (!observation.readable || !observation.flagsPlausible)
                        continue;
                    const FunctionParameterSummary &summary = observation.summary;
                    if (!summary.valid || summary.count > 0xFF || summary.paramEnd < 0 || summary.paramEnd > 0xFFFF)
                        continue;
                    if (summary.count == 0)
                        continue;
                    const auto forwardAddress = Add(sample.address, baseOffset);
                    const auto reverseAddress = Add(sample.address, baseOffset - kReverseBytes);
                    if (!forwardAddress || !reverseAddress ||
                        !memory_.ReadBytes(*forwardAddress, window.bytes.data(), window.bytes.size()).Ok() ||
                        !memory_.ReadBytes(*reverseAddress, window.before.data(), window.before.size()).Ok())
                        continue;
                    window.count = summary.count;
                    window.paramEnd = summary.paramEnd;
                    window.usable = true;
                }
                size_t usableWindows = 0;
                for (const HeaderWindow &window : windows)
                    usableWindows += window.usable ? 1u : 0u;
                size_t bestMatches = 0;
                int32_t bestCountDelta = -1;
                int32_t bestSizeDelta = -1;
                bool bestInReverse = false;
                const auto evaluate = [&](int32_t countDelta, int32_t sizeDelta, bool reverse, size_t &matches)
                {
                    matches = 0;
                    for (const HeaderWindow &window : windows)
                    {
                        if (!window.usable)
                            continue;
                        uint8_t value = 0;
                        uint16_t size = 0;
                        if (reverse)
                        {
                            if (countDelta < 0 || countDelta >= kReverseBytes || sizeDelta < 0 ||
                                sizeDelta + 1 >= kReverseBytes)
                                continue;
                            value = window.before[static_cast<size_t>(countDelta)];
                            size = static_cast<uint16_t>(window.before[static_cast<size_t>(sizeDelta)] |
                                                         (window.before[static_cast<size_t>(sizeDelta) + 1] << 8));
                        }
                        else
                        {
                            if (countDelta + 1 > kWindowBytes || sizeDelta + 2 > kWindowBytes)
                                continue;
                            value = window.bytes[static_cast<size_t>(countDelta)];
                            size = static_cast<uint16_t>(window.bytes[static_cast<size_t>(sizeDelta)] |
                                                         (window.bytes[static_cast<size_t>(sizeDelta) + 1] << 8));
                        }
                        if (value == window.count && size == window.paramEnd)
                            ++matches;
                    }
                };
                for (int32_t countDelta = 0; countDelta + 1 <= kWindowBytes; ++countDelta)
                {
                    for (int32_t sizeDelta = 0; sizeDelta + 2 <= kWindowBytes; ++sizeDelta)
                    {
                        size_t matches = 0;
                        evaluate(countDelta, sizeDelta, false, matches);
                        if (matches > bestMatches)
                        {
                            bestMatches = matches;
                            bestCountDelta = countDelta;
                            bestSizeDelta = sizeDelta;
                            bestInReverse = false;
                        }
                    }
                }
                for (int32_t countDelta = 0; countDelta < kReverseBytes; ++countDelta)
                {
                    for (int32_t sizeDelta = 0; sizeDelta + 1 < kReverseBytes; ++sizeDelta)
                    {
                        size_t matches = 0;
                        evaluate(countDelta, sizeDelta, true, matches);
                        if (matches > bestMatches)
                        {
                            bestMatches = matches;
                            bestCountDelta = countDelta;
                            bestSizeDelta = sizeDelta;
                            bestInReverse = true;
                        }
                    }
                }
                if (bestCountDelta >= 0)
                {
                    report.evidence.push_back("UFunction NumParms/ParmsSize search: flags_offset=" +
                                              std::to_string(baseOffset) +
                                              " best_count_delta=" + std::to_string(bestCountDelta) +
                                              " best_size_delta=" + std::to_string(bestSizeDelta) +
                                              " direction=" + std::string(bestInReverse ? "before-flags" : "after-flags") +
                                              " matched=" + std::to_string(bestMatches) +
                                              " usable=" + std::to_string(usableWindows) +
                                              " of_samples=" + std::to_string(parameterChainSamples));
                }
            }
            {
                constexpr size_t kSummarySamples = 4;
                size_t emptyPropertySamples = 0;
                size_t noParmFlagSamples = 0;
                size_t positiveCountSamples = 0;
                std::string detail;
                size_t captured = 0;
                for (size_t index = 0; index < functions.size(); ++index)
                {
                    const FunctionSample &sample = functions[index];
                    if (!sample.parameterChainValid || diagnosticCandidate.offset < 0)
                        continue;
                    const FunctionObservation &observation = diagnosticCandidate.observations[index];
                    if (!observation.readable)
                        continue;
                    const FunctionParameterSummary &summary = observation.summary;
                    if (sample.properties.empty())
                        ++emptyPropertySamples;
                    if (summary.count > 0)
                        ++positiveCountSamples;
                    bool sawParmFlag = false;
                    bool firstFlagsSet = false;
                    uint64_t firstFlags = 0;
                    for (const PropertyMetadata &property : sample.properties)
                    {
                        if (!firstFlagsSet)
                        {
                            firstFlags = property.flags;
                            firstFlagsSet = true;
                        }
                        if ((property.flags & kCPFParm) != 0)
                        {
                            sawParmFlag = true;
                            break;
                        }
                    }
                    if (!sample.properties.empty() && !sawParmFlag)
                        ++noParmFlagSamples;
                    if (captured < kSummarySamples)
                    {
                        detail += " s" + std::to_string(captured) +
                                  "={fn=" + sample.name +
                                  ",props=" + std::to_string(sample.properties.size()) +
                                  ",count=" + std::to_string(summary.count) +
                                  ",paramEnd=" + std::to_string(summary.paramEnd) +
                                  ",returnOffset=" + std::to_string(summary.returnOffset) +
                                  ",valid=" + std::to_string(summary.valid) +
                                  ",layoutConflict=" + std::to_string(summary.layoutConflict) +
                                  ",sawNonParam=" + std::to_string(summary.sawNonParameter) +
                                  ",firstPropFlags=" + Hex(firstFlags) + "}";
                        ++captured;
                    }
                }
                std::string summaryLine =
                    "UFunction parameter summary sides: func_objects=" + std::to_string(functionObjects) +
                    " counted_samples=" + std::to_string(parameterChainSamples) +
                    " empty_properties=" + std::to_string(emptyPropertySamples) +
                    " no_parm_flag=" + std::to_string(noParmFlagSamples) +
                    " positive_count=" + std::to_string(positiveCountSamples) +
                    " cpf_parm_mask=" + Hex(kCPFParm);
                if (!detail.empty())
                    summaryLine += detail;
                report.evidence.push_back(std::move(summaryLine));
            }
            {
                constexpr int32_t kCandidateBack = 12;
                const int32_t altOffset = diagnosticCandidate.offset - kCandidateBack;
                if (altOffset >= 0)
                {
                    size_t altFlagHits = 0;
                    size_t altReadable = 0;
                    size_t altCountMatches = 0;
                    size_t altSizeMatches = 0;
                    size_t altConstraints = 0;
                    std::string altSample;
                    for (size_t index = 0; index < functions.size(); ++index)
                    {
                        const FunctionSample &sample = functions[index];
                        if (!sample.parameterChainValid)
                            continue;
                        const FunctionObservation &observation = diagnosticCandidate.observations[index];
                        if (!observation.readable || !observation.flagsPlausible)
                            continue;
                        const FunctionParameterSummary &summary = observation.summary;
                        if (!summary.valid || summary.count == 0)
                            continue;
                        ++altConstraints;
                        const auto flagsAddress = Add(sample.address, altOffset);
                        uint32_t altFlags = 0;
                        if (!flagsAddress || !memory_.ReadBytes(*flagsAddress, &altFlags, sizeof(altFlags)).Ok())
                            continue;
                        ++altReadable;
                        if (!isPlausibleFunctionFlags(altFlags))
                            continue;
                        ++altFlagHits;
                        uint8_t countValue = 0;
                        uint16_t sizeValue = 0;
                        const auto countAddress = Add(sample.address, altOffset + 4);
                        const auto sizeAddress = Add(sample.address, altOffset + 6);
                        if (!countAddress || !sizeAddress ||
                            !memory_.ReadBytes(*countAddress, &countValue, sizeof(countValue)).Ok() ||
                            !memory_.ReadBytes(*sizeAddress, &sizeValue, sizeof(sizeValue)).Ok())
                            continue;
                        if (countValue == summary.count)
                            ++altCountMatches;
                        if (sizeValue == summary.paramEnd)
                            ++altSizeMatches;
                        if (altSample.size() < 300)
                            altSample += " s={addr=" + Hex(sample.address) + ",flags=" + Hex(altFlags) +
                                         ",count=" + std::to_string(countValue) +
                                         ",size=" + std::to_string(sizeValue) +
                                         ",expect_count=" + std::to_string(summary.count) +
                                         ",expect_size=" + std::to_string(summary.paramEnd) + "}";
                    }
                    report.evidence.push_back("UFunction flags position check: selected=" +
                                              std::to_string(diagnosticCandidate.offset) +
                                              " alt=" + std::to_string(altOffset) +
                                              " constraints=" + std::to_string(altConstraints) +
                                              " alt_readable=" + std::to_string(altReadable) +
                                              " alt_flags_plausible=" + std::to_string(altFlagHits) +
                                              " alt_count_match=" + std::to_string(altCountMatches) +
                                              " alt_size_match=" + std::to_string(altSizeMatches) +
                                              altSample);
                }
            }
            {
                constexpr int32_t kReturnSpan = 24;
                constexpr uint16_t kReturnDefault = kReturnFlagDefault;
                struct ReturnScan
                {
                    int32_t delta = 0;
                    size_t defaultHits = 0;
                    size_t tested = 0;
                };
                std::vector<ReturnScan> scans;
                for (int32_t delta = -kReturnSpan; delta <= kReturnSpan; delta += 2)
                {
                    ReturnScan entry;
                    entry.delta = delta;
                    for (size_t index = 0; index < functions.size(); ++index)
                    {
                        const FunctionSample &sample = functions[index];
                        if (!sample.parameterChainValid)
                            continue;
                        const FunctionObservation &observation = diagnosticCandidate.observations[index];
                        if (!observation.readable || !observation.flagsPlausible)
                            continue;
                        const auto address = Add(sample.address, diagnosticCandidate.offset + delta);
                        uint16_t value = 0;
                        if (!address || !memory_.ReadBytes(*address, &value, sizeof(value)).Ok())
                            continue;
                        ++entry.tested;
                        if (value == kReturnDefault)
                            ++entry.defaultHits;
                    }
                    if (entry.tested > 0)
                        scans.push_back(entry);
                }
                if (!scans.empty())
                {
                    std::sort(scans.begin(), scans.end(), [](const ReturnScan &left, const ReturnScan &right)
                              { return left.defaultHits > right.defaultHits; });
                    std::string scan;
                    size_t emitted = 0;
                    for (const ReturnScan &entry : scans)
                    {
                        if (emitted++ >= 10)
                            break;
                        scan += " @" + std::to_string(diagnosticCandidate.offset + entry.delta) +
                                "=" + std::to_string(entry.defaultHits) + "/" + std::to_string(entry.tested);
                    }
                    report.evidence.push_back("UFunction ReturnValueOffset search: flags_offset=" +
                                              std::to_string(diagnosticCandidate.offset) +
                                              " default_value=" + Hex(kReturnDefault) +
                                              " best_offset=" + std::to_string(diagnosticCandidate.offset + scans.front().delta) +
                                              " best_delta=" + std::to_string(scans.front().delta) +
                                              " default_hits=" + std::to_string(scans.front().defaultHits) +
                                              " tested=" + std::to_string(scans.front().tested) +
                                              " top:" + scan);
                }
            }
            {
                constexpr int32_t kReturnOffset = -4;
                constexpr uint16_t kReturnDefaultValue = kReturnFlagDefault;
                size_t tested = 0;
                size_t valueIsDefault = 0;
                size_t valueNonDefault = 0;
                size_t expectationNonDefault = 0;
                size_t agree = 0;
                size_t parmBitSeen = 0;
                size_t returnBitSeen = 0;
                std::string detail;
                size_t captured = 0;
                for (size_t index = 0; index < functions.size(); ++index)
                {
                    const FunctionSample &sample = functions[index];
                    if (!sample.parameterChainValid)
                        continue;
                    const FunctionObservation &observation = diagnosticCandidate.observations[index];
                    if (!observation.readable || !observation.flagsPlausible)
                        continue;
                    const auto address = Add(sample.address, diagnosticCandidate.offset + kReturnOffset);
                    uint16_t value = 0;
                    if (!address || !memory_.ReadBytes(*address, &value, sizeof(value)).Ok())
                        continue;
                    ++tested;
                    const uint16_t expected = observation.summary.returnOffset >= 0
                                                  ? static_cast<uint16_t>(observation.summary.returnOffset)
                                                  : kReturnDefaultValue;
                    if (value == kReturnDefaultValue)
                        ++valueIsDefault;
                    else
                        ++valueNonDefault;
                    if (expected != kReturnDefaultValue)
                        ++expectationNonDefault;
                    if (value == expected)
                        ++agree;
                    bool sampleParm = false;
                    bool sampleReturn = false;
                    for (const PropertyMetadata &property : sample.properties)
                    {
                        if ((property.flags & kCPFParm) != 0)
                            sampleParm = true;
                        if ((property.flags & kCPFReturnParm) != 0)
                            sampleReturn = true;
                    }
                    parmBitSeen += sampleParm ? 1u : 0u;
                    returnBitSeen += sampleReturn ? 1u : 0u;
                    if (captured < 4)
                    {
                        detail += " s={fn=" + sample.name +
                                  ",props=" + std::to_string(sample.properties.size()) +
                                  ",value=" + Hex(value) +
                                  ",expected=" + Hex(expected) +
                                  ",has_parm_bit=" + std::to_string(sampleParm) +
                                  ",has_return_bit=" + std::to_string(sampleReturn) + "}";
                        ++captured;
                    }
                }
                if (tested > 0)
                {
                    report.evidence.push_back("UFunction ReturnValueOffset cross-check: offset=" +
                                              std::to_string(diagnosticCandidate.offset + kReturnOffset) +
                                              " tested=" + std::to_string(tested) +
                                              " value_default=" + std::to_string(valueIsDefault) +
                                              " value_nondefault=" + std::to_string(valueNonDefault) +
                                              " expected_nondefault=" + std::to_string(expectationNonDefault) +
                                              " agree=" + std::to_string(agree) +
                                              " parm_bit=" + std::to_string(parmBitSeen) +
                                              " return_bit=" + std::to_string(returnBitSeen) +
                                              detail);
                }
            }
            size_t reportedParameters = 0;
            for (size_t sampleIndex = 0; sampleIndex < functions.size() && reportedParameters < 8; ++sampleIndex)
            {
                for (const PropertyMetadata &parameter : functions[sampleIndex].properties)
                {
                    if (reportedParameters >= 8)
                        break;
                    report.evidence.push_back("UFunction parameter sample=" + std::to_string(sampleIndex) +
                                              " name=" + parameter.name + " class=" + parameter.className +
                                              " flags=" + std::to_string(parameter.flags) +
                                              " cpf_parm=" + std::to_string((parameter.flags & kCPFParm) != 0) +
                                              " offset=" + std::to_string(parameter.offset) +
                                              " element_size=" + std::to_string(parameter.elementSize) +
                                              " array_dim=" + std::to_string(parameter.arrayDim));
                    ++reportedParameters;
                }
            }
        }
        if (best.offset < 0 || !parameterSemanticsComplete || equivalentHeaderCandidates > 1)
        {
            report.ambiguous = equivalentHeaderCandidates > 1;
            std::string mismatchSamples;
            std::string returnSamples;
            size_t reportedSamples = 0;
            size_t reportedReturnSamples = 0;
            for (size_t index = 0; index < functions.size() && reportedSamples < 3; ++index)
            {
                const FunctionSample &sample = functions[index];
                if (!sample.parameterChainValid || diagnosticCandidate.offset < 0)
                    continue;
                const FunctionObservation &observation = diagnosticCandidate.observations[index];
                if (!observation.readable || !observation.flagsPlausible || observation.shapeMatches)
                    continue;
                mismatchSamples += " sample_index=" + std::to_string(index) +
                                   " function=" + sample.name + " class=" + sample.className +
                                   " expected_count=" + std::to_string(observation.summary.count) +
                                   " actual_count=" + std::to_string(observation.numParams) +
                                   " expected_size=" + std::to_string(observation.summary.paramEnd) +
                                   " actual_size=" + std::to_string(observation.paramSize);
                ++reportedSamples;
            }
            for (size_t index = 0; index < functions.size() && reportedReturnSamples < 8; ++index)
            {
                const FunctionSample &sample = functions[index];
                if (!sample.parameterChainValid || diagnosticCandidate.offset < 0)
                    continue;
                const FunctionObservation &observation = diagnosticCandidate.observations[index];
                if (observation.readable && observation.flagsPlausible && observation.returnMatches)
                    continue;
                const FunctionParameterSummary &summary = observation.summary;
                const uint16_t expectedReturnOffset = summary.returnOffset >= 0
                                                          ? static_cast<uint16_t>(summary.returnOffset)
                                                          : std::numeric_limits<uint16_t>::max();
                returnSamples += " sample_index=" + std::to_string(index) +
                                 " address=" + Hex(sample.address) +
                                 " function=" + sample.name + " class=" + sample.className +
                                 " object_flags=" + std::to_string(sample.objectFlags) +
                                 " readable=" + std::to_string(observation.readable) +
                                 " flags=" + std::to_string(observation.flags) +
                                 " flags_plausible=" + std::to_string(observation.flagsPlausible) +
                                 " scored=" + std::to_string(observation.readable && observation.flagsPlausible) +
                                 " summary_valid=" + std::to_string(summary.valid) +
                                 " properties=" + std::to_string(sample.properties.size()) +
                                 " derived_count=" + std::to_string(summary.count) +
                                 " actual=" + std::to_string(observation.returnOffset) +
                                 " expected=" + std::to_string(expectedReturnOffset);
                ++reportedReturnSamples;
            }
            report.failures.push_back("UFunction layout candidate was rejected; parameter_chain_samples=" +
                                      std::to_string(parameterChainSamples) + " minimum_header_samples=" +
                                      std::to_string(minimumHeaderSamples) + candidateSummary +
                                      " count_mismatch=" + std::to_string(diagnosticCandidate.countMismatches) +
                                      " size_mismatch=" + std::to_string(diagnosticCandidate.sizeMismatches) +
                                      " both_mismatch=" + std::to_string(diagnosticCandidate.bothMismatches) +
                                      " invalid_shape=" + std::to_string(diagnosticCandidate.invalidShapes) +
                                      " return_mismatch=" + std::to_string(diagnosticCandidate.returnMismatches) +
                                      " equivalent_candidates=" + std::to_string(equivalentHeaderCandidates) +
                                      " return_samples=" + returnSamples +
                                      mismatchSamples);
            return false;
        }
        schema.ufunction.functionFlags = best.offset;
        schema.ufunction.numParams = best.offset + best.fields.count;
        schema.ufunction.paramSize = best.offset + best.fields.size;
        schema.ufunction.returnValueOffset = best.offset + best.fields.returnOffset;
        report.evidence.push_back("resolved UFunction::FunctionFlags, NumParms and ParmsSize from multiple samples;" + candidateSummary);

        struct NativeCandidate
        {
            int32_t offset = -1;
            size_t nativeSamples = 0;
            size_t moduleExecutableHits = 0;
            size_t outsideModuleExecutableHits = 0;
            size_t missingHits = 0;
            size_t nonNativeSamples = 0;
            size_t nonNativeModuleExecutableHits = 0;
            size_t nonNativeOutsideModuleExecutableHits = 0;
            size_t nonNativeMissingHits = 0;
            size_t readFailures = 0;
        };
        NativeCandidate bestNative;
        NativeCandidate bestObservedNative;
        size_t equivalentNativeCandidates = 0;
        const size_t requiredNativeSamples = std::max<size_t>(4, parameterChainSamples / 4);
        const auto isModuleAddress = [&](uintptr_t address)
        {
            return moduleBase_ != 0 && moduleEnd_ > moduleBase_ &&
                   address >= moduleBase_ && address < moduleEnd_;
        };
        const auto recordFunctionPointer = [&](uintptr_t value, size_t &moduleHits,
                                               size_t &outsideModuleHits, size_t &missingHits)
        {
            if (value != 0 && memory_.IsExecutable(value, sizeof(uintptr_t)))
            {
                if (isModuleAddress(value))
                    ++moduleHits;
                else
                    ++outsideModuleHits;
            }
            else
                ++missingHits;
        };
        for (const int32_t delta : nativeFunctionDeltas)
        {
            NativeCandidate candidate;
            candidate.offset = best.offset + delta;
            for (size_t index = 0; index < functions.size(); ++index)
            {
                const FunctionSample &sample = functions[index];
                if (!sample.parameterChainValid)
                    continue;
                const FunctionObservation &observation = best.observations[index];
                const auto nativeAddress = Add(sample.address, candidate.offset);
                if (!observation.readable || !observation.flagsPlausible || !nativeAddress)
                    continue;
                const uint32_t flags = observation.flags;
                uintptr_t native = 0;
                if (!memory_.Read(*nativeAddress, native))
                {
                    ++candidate.readFailures;
                    if ((flags & kFUNCNative) != 0)
                    {
                        ++candidate.nativeSamples;
                        ++candidate.missingHits;
                    }
                    else
                    {
                        ++candidate.nonNativeSamples;
                        ++candidate.nonNativeMissingHits;
                    }
                    continue;
                }

                if ((flags & kFUNCNative) != 0)
                {
                    ++candidate.nativeSamples;
                    recordFunctionPointer(native, candidate.moduleExecutableHits,
                                          candidate.outsideModuleExecutableHits, candidate.missingHits);
                }
                else
                {
                    ++candidate.nonNativeSamples;
                    recordFunctionPointer(native, candidate.nonNativeModuleExecutableHits,
                                          candidate.nonNativeOutsideModuleExecutableHits,
                                          candidate.nonNativeMissingHits);
                }
            }

            if (bestObservedNative.offset < 0 ||
                candidate.moduleExecutableHits > bestObservedNative.moduleExecutableHits ||
                (candidate.moduleExecutableHits == bestObservedNative.moduleExecutableHits &&
                 candidate.nativeSamples > bestObservedNative.nativeSamples))
                bestObservedNative = candidate;

            const size_t requiredNativeHits = (candidate.nativeSamples * 3 + 3) / 4;
            const bool hardValid = moduleBase_ != 0 && moduleEnd_ > moduleBase_ &&
                                   candidate.nativeSamples >= requiredNativeSamples &&
                                   candidate.moduleExecutableHits >= requiredNativeHits;
            if (!hardValid)
                continue;

            const auto betterNativeCandidate = [](const NativeCandidate &left, const NativeCandidate &right)
            {
                if (left.moduleExecutableHits != right.moduleExecutableHits)
                    return left.moduleExecutableHits > right.moduleExecutableHits;
                if (left.nativeSamples != right.nativeSamples)
                    return left.nativeSamples > right.nativeSamples;
                if (left.outsideModuleExecutableHits != right.outsideModuleExecutableHits)
                    return left.outsideModuleExecutableHits < right.outsideModuleExecutableHits;
                if (left.missingHits != right.missingHits)
                    return left.missingHits < right.missingHits;
                if (left.nonNativeModuleExecutableHits != right.nonNativeModuleExecutableHits)
                    return left.nonNativeModuleExecutableHits > right.nonNativeModuleExecutableHits;
                if (left.nonNativeOutsideModuleExecutableHits != right.nonNativeOutsideModuleExecutableHits)
                    return left.nonNativeOutsideModuleExecutableHits < right.nonNativeOutsideModuleExecutableHits;
                if (left.nonNativeMissingHits != right.nonNativeMissingHits)
                    return left.nonNativeMissingHits < right.nonNativeMissingHits;
                return false;
            };
            const auto sameNativeEvidence = [](const NativeCandidate &left, const NativeCandidate &right)
            {
                return left.nativeSamples == right.nativeSamples &&
                       left.moduleExecutableHits == right.moduleExecutableHits &&
                       left.outsideModuleExecutableHits == right.outsideModuleExecutableHits &&
                       left.missingHits == right.missingHits &&
                       left.nonNativeSamples == right.nonNativeSamples &&
                       left.nonNativeModuleExecutableHits == right.nonNativeModuleExecutableHits &&
                       left.nonNativeOutsideModuleExecutableHits == right.nonNativeOutsideModuleExecutableHits &&
                       left.nonNativeMissingHits == right.nonNativeMissingHits;
            };
            if (bestNative.offset < 0 || betterNativeCandidate(candidate, bestNative))
            {
                bestNative = candidate;
                equivalentNativeCandidates = 1;
            }
            else if (sameNativeEvidence(candidate, bestNative))
            {
                ++equivalentNativeCandidates;
            }
        }
        const NativeCandidate &diagnosticNative = bestNative.offset >= 0 ? bestNative : bestObservedNative;
        const size_t requiredNativeHits = (diagnosticNative.nativeSamples * 3 + 3) / 4;
        if (bestNative.offset < 0 || bestNative.nativeSamples < requiredNativeSamples ||
            bestNative.moduleExecutableHits < requiredNativeHits || equivalentNativeCandidates > 1)
        {
            report.ambiguous = equivalentNativeCandidates > 1;
            report.failures.push_back("UFunction::ExecFunction was not resolved after header selection; flags_offset=" +
                                      std::to_string(schema.ufunction.functionFlags) +
                                      " native_offset=" + std::to_string(diagnosticNative.offset) +
                                      " native_samples=" + std::to_string(diagnosticNative.nativeSamples) +
                                      " required_native_samples=" + std::to_string(requiredNativeSamples) +
                                      " module_executable_hits=" + std::to_string(diagnosticNative.moduleExecutableHits) +
                                      " required_executable_hits=" + std::to_string(requiredNativeHits) +
                                      " outside_module_executable_hits=" +
                                      std::to_string(diagnosticNative.outsideModuleExecutableHits) +
                                      " missing=" + std::to_string(diagnosticNative.missingHits) +
                                      " non_native_samples=" + std::to_string(diagnosticNative.nonNativeSamples) +
                                      " non_native_module_executable_hits=" +
                                      std::to_string(diagnosticNative.nonNativeModuleExecutableHits) +
                                      " non_native_outside_module_executable_hits=" +
                                      std::to_string(diagnosticNative.nonNativeOutsideModuleExecutableHits) +
                                      " non_native_missing=" + std::to_string(diagnosticNative.nonNativeMissingHits) +
                                      " equivalent_candidates=" + std::to_string(equivalentNativeCandidates) +
                                      " module_base=" + Hex(moduleBase_) +
                                      " module_end=" + Hex(moduleEnd_) + candidateSummary);
            return false;
        }
        schema.ufunction.nativeFunction = bestNative.offset;
        const int32_t nativeTailDelta = bestNative.offset - best.offset;
        report.evidence.push_back("resolved UFunction::ExecFunction from module executable pointers; offset=" +
                                  std::to_string(schema.ufunction.nativeFunction) + " hits=" +
                                  std::to_string(bestNative.moduleExecutableHits) + " native_samples=" +
                                  std::to_string(bestNative.nativeSamples) + " outside_module=" +
                                  std::to_string(bestNative.outsideModuleExecutableHits) + " non_native_samples=" +
                                  std::to_string(bestNative.nonNativeSamples) + " selected_read_failures=" +
                                  std::to_string(bestNative.readFailures));
        report.versionEvidence.push_back({"ufunction-native-tail",
                                          "native_function_offset=" + std::to_string(schema.ufunction.nativeFunction) +
                                              " tail_delta=" + std::to_string(nativeTailDelta),
                                          VersionEvidenceStrength::Medium,
                                          "tail position is build-conditional; does not uniquely identify WITH_LIVE_CODING"});

        std::vector<uintptr_t> owners;
        for (const char *ownerName : {"KismetSystemLibrary", "Actor", "PlayerController"})
        {
            const auto owner = FindObjectByName(schema, ownerName);
            if (!owner || *owner == 0)
            {
                report.evidence.push_back("UFunction children owner name=" + std::string(ownerName) +
                                          " address=0x0 status=unavailable");
                continue;
            }
            const auto *identity = session_.FindObject(schema, *owner);
            const bool duplicate = std::find(owners.begin(), owners.end(), *owner) != owners.end();
            report.evidence.push_back("UFunction children owner name=" + std::string(ownerName) +
                                      " address=" + Hex(*owner) + " status=" + (duplicate ? "duplicate" : "found") +
                                      " runtime_class=" + (identity ? identity->className : "unknown"));
            if (!duplicate)
                owners.push_back(*owner);
        }
        const uint64_t childrenReadFailuresBefore = memory_.Stats().failures;
        struct ChildrenCandidate
        {
            int32_t offset = -1;
            std::vector<uintptr_t> heads;
            size_t matchedOwners = 0;
        };
        std::vector<ChildrenCandidate> childrenCandidates;
        size_t rejectedPointers = 0;
        const size_t objectExtent = static_cast<size_t>(std::max({schema.uobject.classPointer + static_cast<int32_t>(sizeof(uintptr_t)),
                                                                  schema.uobject.outer + static_cast<int32_t>(sizeof(uintptr_t)),
                                                                  schema.uobject.name + schema.fname.size,
                                                                  schema.uobject.internalIndex + 4}));
        for (int32_t offset = 0x20; offset <= 0x180; offset += 4)
        {
            size_t matches = 0;
            bool mismatch = false;
            ChildrenCandidate candidate;
            candidate.offset = offset;
            candidate.heads.reserve(owners.size());
            for (const uintptr_t owner : owners)
            {
                uintptr_t child = 0;
                const auto address = Add(owner, offset);
                if (!address || !memory_.IsReadable(*address, sizeof(child)))
                {
                    ++rejectedPointers;
                    mismatch = true;
                    break;
                }
                if (!memory_.Read(*address, child))
                {
                    mismatch = true;
                    break;
                }
                candidate.heads.push_back(child);
                if (child == 0)
                    continue;
                if (!session_.FindObject(schema, child) || !memory_.IsReadable(child, objectExtent))
                {
                    ++rejectedPointers;
                    mismatch = true;
                    break;
                }
                const auto cls = model.Class(child);
                if (!cls || !memory_.IsReadable(*cls, objectExtent))
                {
                    ++rejectedPointers;
                    mismatch = true;
                    break;
                }
                const auto index = model.InternalIndex(child);
                const auto outer = model.Outer(child);
                const auto className = model.Name(*cls);
                if (!index || *index < 0 || *index >= bootstrap_->objects->Count() ||
                    bootstrap_->objects->ReadObject(*index).address != child || !outer || *outer != owner ||
                    !className || (!IsFunctionFieldKind(FieldKindFromRuntimeName(*className, false)) && (schema.features.useFProperty || !IsPropertyFieldKind(FieldKindFromRuntimeName(*className, false)))))
                {
                    mismatch = true;
                    break;
                }
                bool sawFunction = false;
                std::unordered_set<uintptr_t> visited;
                for (uintptr_t node = child; node != 0;)
                {
                    const auto *identity = session_.FindObject(schema, node);
                    const auto nextAddress = Add(node, schema.ufield.next);
                    if (visited.size() >= 4096)
                    {
                        report.sampleTruncated = true;
                        report.searchComplete = false;
                        mismatch = true;
                        break;
                    }
                    if (!identity || !visited.insert(node).second ||
                        !nextAddress || !memory_.IsReadable(*nextAddress, sizeof(uintptr_t)) ||
                        !memory_.IsReadable(node, objectExtent) || !memory_.IsReadable(identity->classAddress, objectExtent))
                    {
                        ++rejectedPointers;
                        mismatch = true;
                        break;
                    }
                    const auto field = model.UField(node);
                    const auto fieldOuter = model.Outer(node);
                    if (!field || !fieldOuter || *fieldOuter != owner || field->classAddress != identity->classAddress ||
                        (!IsFunctionFieldKind(field->kind) && (schema.features.useFProperty || !IsPropertyFieldKind(field->kind))))
                    {
                        mismatch = true;
                        break;
                    }
                    sawFunction = sawFunction || IsFunctionFieldKind(field->kind);
                    node = field->nextAddress;
                }
                if (mismatch || !sawFunction)
                {
                    mismatch = true;
                    break;
                }
                ++matches;
            }
            candidate.matchedOwners = matches;
            if (!mismatch && matches >= 2)
                childrenCandidates.push_back(std::move(candidate));
        }
        report.evidence.push_back("UFunction children validation owners=" + std::to_string(owners.size()) +
                                  " candidates=" + std::to_string(childrenCandidates.size()) +
                                  " rejected_pointers=" + std::to_string(rejectedPointers) +
                                  " parameter_chain_samples=" + std::to_string(parameterChainSamples) +
                                  " parameter_semantics_complete=" + std::to_string(parameterSemanticsComplete) +
                                  " property_schema_validated=" + std::to_string(schema.validation.properties) +
                                  " index_limited=" + std::to_string(session_.indexLimited) +
                                  " read_failures=" + std::to_string(memory_.Stats().failures - childrenReadFailuresBefore));
        for (const ChildrenCandidate &candidate : childrenCandidates)
        {
            std::string heads;
            for (size_t ownerIndex = 0; ownerIndex < candidate.heads.size(); ++ownerIndex)
            {
                if (!heads.empty())
                    heads += ",";
                heads += Hex(candidate.heads[ownerIndex]);
            }
            report.evidence.push_back("UFunction children chain candidate offset=" + std::to_string(candidate.offset) +
                                      " matched_owners=" + std::to_string(candidate.matchedOwners) +
                                      " owners=" + std::to_string(owners.size()) + " heads=" + heads);
        }
        report.rejectedCandidates += rejectedPointers;

        int32_t selectedChildren = childrenCandidates.size() == 1 ? childrenCandidates.front().offset : -1;
        const char *selectionReason = childrenCandidates.size() == 1 ? "unique-chain-candidate" : "unresolved";

        // 一条已验证的 UProperty 链构成正向证据，不依赖于有限索引中缺失的对象
        if (selectedChildren < 0 && childrenCandidates.size() > 1 && !schema.features.useFProperty &&
            schema.validation.properties && report.evidenceComplete && propertyChainOffset >= 0 &&
            inputChildrenOffset == propertyChainOffset && parameterSemanticsComplete &&
            parameterChainSamples >= minimumHeaderSamples)
        {
            const auto propertyChain = std::find_if(childrenCandidates.begin(), childrenCandidates.end(),
                                                    [&](const ChildrenCandidate &candidate)
                                                    { return candidate.offset == propertyChainOffset && candidate.matchedOwners >= 2; });
            if (propertyChain != childrenCandidates.end())
            {
                selectedChildren = propertyChain->offset;
                selectionReason = "validated-property-parameter-chain";
                report.evidence.push_back("UFunction children selected from validated UProperty chain offset=" +
                                          std::to_string(selectedChildren) +
                                          " property_schema=" + std::to_string(schema.validation.properties) +
                                          " parameter_chain_samples=" + std::to_string(parameterChainSamples) +
                                          " minimum_header_samples=" + std::to_string(minimumHeaderSamples) +
                                          " owner_chain_matches=" + std::to_string(propertyChain->matchedOwners));
            }
        }

        if (selectedChildren < 0 && childrenCandidates.size() > 1 && !session_.indexLimited && !session_.indexReadFailed)
        {
            const auto hasStoredIdentity = [&](const SchemaProbeSession::ObjectSample &object)
            {
                const auto index = model.InternalIndex(object.address);
                const auto cls = model.Class(object.address);
                if (!index || *index != object.index || *index < 0 || *index >= bootstrap_->objects->Count() ||
                    !cls || *cls != object.classAddress)
                    return false;
                const auto stored = bootstrap_->objects->ReadObject(*index);
                return stored.IsValid() && stored.address == object.address;
            };
            std::vector<bool> usableOwners(owners.size(), false);
            for (size_t ownerIndex = 0; ownerIndex < owners.size(); ++ownerIndex)
            {
                if (std::none_of(childrenCandidates.begin(), childrenCandidates.end(), [&](const auto &candidate)
                                 { return candidate.heads[ownerIndex] == 0; }))
                    continue;
                const auto *owner = session_.FindObject(schema, owners[ownerIndex]);
                if (!owner || (owner->flags & (kRFClassDefaultObject | kRFUnavailableDefinition)) != 0 ||
                    !hasStoredIdentity(*owner))
                    continue;
                const auto kind = model.DefinitionKindForClass(owner->classAddress);
                usableOwners[ownerIndex] = kind && *kind == DefinitionKind::Class;
            }

            const auto isUsableFunction = [&](const SchemaProbeSession::ObjectSample &object)
            {
                if (!hasStoredIdentity(object))
                    return false;
                const auto read = [&](int32_t offset, auto &value)
                {
                    const auto address = Add(object.address, offset);
                    return address && memory_.Read(*address, value);
                };
                uint32_t flags = 0;
                uint8_t numParams = 0;
                uint16_t paramSize = 0;
                uint16_t returnOffset = 0;
                uintptr_t native = 0;
                if (!read(schema.ufunction.functionFlags, flags) || !isPlausibleFunctionFlags(flags) ||
                    (flags & kFUNCNative) == 0 || !read(schema.ufunction.nativeFunction, native) ||
                    !isModuleAddress(native) || !memory_.IsExecutable(native, sizeof(uintptr_t)) ||
                    !read(schema.ufunction.numParams, numParams) || !read(schema.ufunction.paramSize, paramSize) ||
                    !read(schema.ufunction.returnValueOffset, returnOffset))
                    return false;

                FunctionSample sample;
                sample.address = object.address;
                readParameterChain(sample);
                if (!sample.parameterChainValid)
                    return false;
                const auto summary = AnalyzeFunctionParameters(sample.properties, flags,
                                                               schema.features.functionDefaultsContinueAfterInitializer);
                const int32_t expectedReturn = summary.returnOffset < 0 ? kReturnFlagDefault : summary.returnOffset;
                return summary.valid && numParams == summary.count && paramSize == summary.paramEnd &&
                       returnOffset == expectedReturn;
            };

            // 已完成加载的引擎类存在有效原生函数定义时，其 Children 不能为空
            std::vector<uintptr_t> functionWitnesses(owners.size(), 0);
            size_t witnessesNeeded = static_cast<size_t>(std::count(usableOwners.begin(), usableOwners.end(), true));
            for (const auto &object : session_.Objects(schema))
            {
                if (witnessesNeeded == 0)
                    break;
                if (!IsFunctionFieldKind(FieldKindFromRuntimeName(object.className, false)) ||
                    (object.flags & (kRFClassDefaultObject | kRFUnavailableDefinition)) != 0)
                    continue;
                const auto outer = model.Outer(object.address);
                if (!outer)
                    continue;
                const auto owner = std::find(owners.begin(), owners.end(), *outer);
                if (owner == owners.end())
                    continue;
                const size_t ownerIndex = static_cast<size_t>(owner - owners.begin());
                if (usableOwners[ownerIndex] && functionWitnesses[ownerIndex] == 0 && isUsableFunction(object))
                {
                    functionWitnesses[ownerIndex] = object.address;
                    --witnessesNeeded;
                    report.evidence.push_back("UFunction children nonempty owner=" + Hex(*owner) +
                                              " function=" + Hex(object.address) + " name=" + object.name);
                }
            }

            std::vector<int32_t> remaining;
            for (const ChildrenCandidate &candidate : childrenCandidates)
            {
                bool contradicted = false;
                for (size_t ownerIndex = 0; ownerIndex < owners.size(); ++ownerIndex)
                {
                    if (candidate.heads[ownerIndex] == 0 && functionWitnesses[ownerIndex] != 0)
                    {
                        report.evidence.push_back("UFunction children rejected offset=" + std::to_string(candidate.offset) +
                                                  " owner=" + Hex(owners[ownerIndex]) + " reason=empty-with-function");
                        contradicted = true;
                        break;
                    }
                }
                if (!contradicted)
                    remaining.push_back(candidate.offset);
            }
            if (remaining.size() == 1)
            {
                selectedChildren = remaining.front();
                selectionReason = "unique-nonempty-owner-chain";
            }
        }

        const bool consistent = schema.features.useFProperty || selectedChildren == propertyChainOffset;
        const char *consistencyStatus = "unresolved";
        if (selectedChildren >= 0)
            consistencyStatus = consistent ? "consistent" : "dependency-conflict";
        report.evidence.push_back("UFunction children consistency parameter_source=" +
                                  std::string(schema.features.useFProperty ? "child-properties" : "children") +
                                  " input_children=" + std::to_string(inputChildrenOffset) +
                                  " parameter_chain_offset=" + std::to_string(propertyChainOffset) +
                                  " selected_children=" + std::to_string(selectedChildren) +
                                  " selection=" + selectionReason + " status=" + consistencyStatus);
        if (selectedChildren < 0)
        {
            report.ambiguous = childrenCandidates.size() > 1;
            report.failures.push_back("UStruct::Children requires one uncontradicted candidate validated by multiple class-owned function chains");
            return false;
        }
        // UProperty 的属性及参数证据依赖同一个 Children 偏移，不能在确认后替换该输入
        if (!consistent)
        {
            report.evidenceComplete = false;
            report.failures.push_back("UStruct::Children conflicts with the validated property and parameter chain; input=" +
                                      std::to_string(propertyChainOffset) + " selected=" + std::to_string(selectedChildren));
            return false;
        }
        schema.ustruct.children = selectedChildren;

        schema.validation.functions = true;
        report.evidence.push_back("resolved UField::Next and UStruct::Children for UFunction reflection; next=" +
                                  std::to_string(schema.ufield.next) + " children=" +
                                  std::to_string(schema.ustruct.children));
        return true;
    }

} // namespace nextdumper::ue::schema_probe
