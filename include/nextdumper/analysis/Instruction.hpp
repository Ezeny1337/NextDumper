#pragma once

#include <cstdint>

namespace nextdumper::analysis
{
    enum class InstructionKind : uint8_t
    {
        Other,
        SetBase,
        AddImmediate,
        AddShiftedRegister,
        AddExtendedRegister,
        LoadLiteral,
        Load,
        Store,
        LoadPair,
        StorePair,
        MoveImmediate,
        MoveRegister,
        LogicalShiftRight,
        ArithmeticShiftRight, // 算术右移与逻辑右移共用 Shift 字段；符号扩展用 BitWidth 表示目标位宽
        SignExtend,
        BitfieldInsert,
        BitfieldExtract,
        AndImmediate,
        TestBit,
        Call,
        Branch,
        ConditionalBranch,
        Return,
        Prologue,
        IfThen, // Value 保存 Thumb IT 的 firstcond:mask 状态
        AndRegister,
    };

    enum class ShiftKind : uint8_t
    {
        None,
        Lsl,
        Lsr,
        Asr,
        Ror,
    };

    enum class ExtendKind : uint8_t
    {
        None,
        Uxtb,
        Uxth,
        Uxtw,
        Uxtx,
        Sxtb,
        Sxth,
        Sxtw,
        Sxtx,
    };

    struct Instruction
    {
        InstructionKind Kind = InstructionKind::Other;

        int Dest = -1;
        int Dest2 = -1;
        int Base = -1;
        int Source = -1;
        int MemoryIndex = -1;

        uint64_t Value = 0;
        uint64_t ValueMask = UINT64_MAX;
        uint64_t Mask = 0;
        int64_t Offset = 0;

        uint8_t AccessWidth = 0;
        uint8_t Length = 4;
        uint8_t OperandWidth = 8;
        uint8_t Shift = 0;
        uint8_t MemoryIndexShift = 0;
        uint8_t Bit = 0;
        uint8_t BitWidth = 0;

        ShiftKind ShiftType = ShiftKind::None;
        ExtendKind Extend = ExtendKind::None;

        bool bSignExtends = false;
        bool bWritesBackBase = false;
        bool bUnprivilegedAccess = false; // LDRT/STRT 执行非特权内存访问
        bool bClobbersAll = false;
        bool bExactAddress = false;
        bool bComposes = false;
        bool bAddressLike = false;
        bool bConditional = false;
        bool bSwitchesMode = false;
        bool bBranchesOnTest = false;
    };
} // namespace nextdumper::analysis
