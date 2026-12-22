#include "nextdumper/binding/RuntimeBinding.hpp"

namespace nextdumper::binding
{
    bool ObjectContainerLayout::IsValid() const
    {
        if (packedPointers && sizeof(uintptr_t) != 8)
            return false;
        if (objectsOffset < 0 || numElementsOffset < 0 || itemObjectOffset < 0 || itemStride <= 0 || itemIndexOffset < 0 ||
            itemObjectOffset > itemStride || sizeof(uintptr_t) > static_cast<size_t>(itemStride - itemObjectOffset))
            return false;
        if (itemSerialOffset < -1 || (itemSerialOffset >= 0 && itemSerialOffset > itemStride - 4))
            return false;
        const int64_t objectsEnd = int64_t{objectsOffset} + static_cast<int64_t>(sizeof(uintptr_t));
        const auto overlaps = [](int64_t left, int64_t leftSize, int64_t right, int64_t rightSize)
        { return left < right + rightSize && right < left + leftSize; };
        if (kind == ObjectContainerKind::Chunked)
        {
            if (maxElementsOffset < 0 || numChunksOffset < 0 || maxChunksOffset < 0 || elementsPerChunk <= 0 ||
                overlaps(objectsOffset, sizeof(uintptr_t), numElementsOffset, sizeof(int32_t)) ||
                overlaps(objectsOffset, sizeof(uintptr_t), maxElementsOffset, sizeof(int32_t)) ||
                overlaps(objectsOffset, sizeof(uintptr_t), numChunksOffset, sizeof(int32_t)) ||
                overlaps(objectsOffset, sizeof(uintptr_t), maxChunksOffset, sizeof(int32_t)) ||
                overlaps(numElementsOffset, sizeof(int32_t), maxElementsOffset, sizeof(int32_t)) ||
                overlaps(numElementsOffset, sizeof(int32_t), numChunksOffset, sizeof(int32_t)) ||
                overlaps(numElementsOffset, sizeof(int32_t), maxChunksOffset, sizeof(int32_t)) ||
                overlaps(maxElementsOffset, sizeof(int32_t), numChunksOffset, sizeof(int32_t)) ||
                overlaps(maxElementsOffset, sizeof(int32_t), maxChunksOffset, sizeof(int32_t)) ||
                overlaps(numChunksOffset, sizeof(int32_t), maxChunksOffset, sizeof(int32_t)))
                return false;
            if (!chunkFieldsValidated)
            {
                const int64_t expectedMaxElements = int64_t{objectsOffset} + 2 * sizeof(uintptr_t);
                const int64_t int32Size = static_cast<int64_t>(sizeof(int32_t));
                return maxElementsOffset == expectedMaxElements &&
                       numElementsOffset == expectedMaxElements + int32Size &&
                       maxChunksOffset == expectedMaxElements + 2 * int32Size &&
                       numChunksOffset == expectedMaxElements + 3 * int32Size;
            }
            return true;
        }
        if (maxElementsOffset < 0)
            return false;
        return (int64_t{numElementsOffset} + 4 <= objectsOffset || numElementsOffset >= objectsEnd) &&
               (int64_t{maxElementsOffset} + 4 <= objectsOffset || maxElementsOffset >= objectsEnd) &&
               (int64_t{numElementsOffset} + 4 <= maxElementsOffset ||
                int64_t{maxElementsOffset} + 4 <= numElementsOffset);
    }

    bool NameArrayLayout::IsValid() const
    {
        return chunksOffset >= 0 && elementsPerChunk > 0 && entryIndexOffset >= 0 && entryStringOffset >= 0;
    }

    bool NamePoolLayout::IsValid() const
    {
        return blocksOffset >= 0 && blocksBit >= 1 && blocksBit <= 24 && (entryStride == 2 || entryStride == 4) &&
               entryHeaderOffset >= 0 && entryHeaderOffset <= 64 && entryStringOffset >= entryHeaderOffset + 2 &&
               entryStringOffset <= 128 && entryLengthShift >= 1 && entryLengthShift < 16 && entryWideMask != 0 &&
               (entryWideMask & static_cast<uint16_t>(entryWideMask - 1)) == 0 &&
               entryWideMask < (uint32_t{1} << entryLengthShift) &&
               currentBlockFromBlocks.has_value() == byteCursorFromBlocks.has_value();
    }

    std::optional<NamePoolAddresses> NamePoolLayout::Locate(uintptr_t root) const
    {
        if (root == 0 || !IsValid() || root > UINTPTR_MAX - static_cast<uintptr_t>(blocksOffset))
            return std::nullopt;
        NamePoolAddresses addresses{root + static_cast<uintptr_t>(blocksOffset), 0, 0};
        const auto relative = [&](int32_t offset) -> std::optional<uintptr_t>
        {
            const uint64_t magnitude = offset < 0 ? static_cast<uint64_t>(-int64_t{offset}) : static_cast<uint64_t>(offset);
            if (offset < 0)
                return magnitude <= addresses.blocks ? std::optional<uintptr_t>(addresses.blocks - magnitude) : std::nullopt;
            return magnitude <= UINTPTR_MAX - addresses.blocks ? std::optional<uintptr_t>(addresses.blocks + magnitude) : std::nullopt;
        };
        if (HasPublicationBoundary())
        {
            const auto current = relative(*currentBlockFromBlocks);
            const auto cursor = relative(*byteCursorFromBlocks);
            if (!current || !cursor || *cursor == 0)
                return std::nullopt;
            addresses.currentBlock = *current;
            addresses.byteCursor = *cursor;
        }
        return addresses;
    }

    bool NameContainerLayout::IsValid() const
    {
        return kind == NameContainerKind::Pool ? pool.IsValid() : array.IsValid();
    }

    bool DecodePlan::IsIdentity() const
    {
        const auto descriptor = Describe();
        return descriptor.IsValid() && descriptor.customSlots == 0 && nameText.IsIdentity();
    }

    decoding::DecodeDescriptor DecodePlan::Describe() const
    {
        using decoding::DecodeSlot;
        decoding::DecodeDescriptor descriptor;
        if (const auto *codec = nameText.BuiltinCodec())
            descriptor.nameText = *codec;
        const auto mark = [&](DecodeSlot slot, const auto &decoder)
        {
            if (decoder.IsCustom())
                descriptor.customSlots |= decoding::DecodeSlotBit(slot);
        };
        mark(DecodeSlot::ObjectStorage, objectStorage);
        mark(DecodeSlot::ObjectChunk, objectChunk);
        mark(DecodeSlot::ObjectPointer, objectPointer);
        mark(DecodeSlot::ObjectClass, objectClass);
        mark(DecodeSlot::ObjectOuter, objectOuter);
        mark(DecodeSlot::NameBlocks, nameBlocks);
        mark(DecodeSlot::NameChunks, nameChunks);
        mark(DecodeSlot::NameEntry, nameEntry);
        mark(DecodeSlot::ObjectCount, objectCount);
        mark(DecodeSlot::ObjectFlags, objectFlags);
        mark(DecodeSlot::ObjectIndex, objectIndex);
        mark(DecodeSlot::NameIndex, nameIndex);
        mark(DecodeSlot::NameNumber, nameNumber);
        mark(DecodeSlot::NameEntryIndex, nameEntryIndex);
        mark(DecodeSlot::NameHeader, nameHeader);
        mark(DecodeSlot::NameText, nameText);
        return descriptor;
    }

    bool DecodePlan::IsValid() const
    {
        return objectStorage.IsValid() && objectChunk.IsValid() && objectPointer.IsValid() &&
               objectClass.IsValid() && objectOuter.IsValid() && nameBlocks.IsValid() && nameChunks.IsValid() &&
               nameEntry.IsValid() && objectCount.IsValid() && objectFlags.IsValid() && objectIndex.IsValid() &&
               nameIndex.IsValid() && nameNumber.IsValid() && nameEntryIndex.IsValid() && nameHeader.IsValid() && nameText.IsValid();
    }

    bool RuntimeBinding::IsValid() const
    {
        return objectRoot.address != 0 && nameRoot.address != 0 && objects.IsValid() && names.IsValid() &&
               decode.IsValid() && (names.kind == NameContainerKind::Pool || !decode.nameText.RequiresLength()) &&
               objectSchema && report.objectContainerValidated && report.nameContainerValidated &&
               report.semanticValidationPassed;
    }
} // namespace nextdumper::binding
