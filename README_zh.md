# NextDumper

**面向 Android 的 Unreal Engine 运行时 SDK 生成器与外部内存访问库。**

[![Language](https://img.shields.io/badge/language-C%2B%2B20-00599C?logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Build system](https://img.shields.io/badge/build-CMake%20%7C%20Ninja-064F8C?logo=cmake&logoColor=white)](https://cmake.org/)
[![Platform](https://img.shields.io/badge/platform-Android-3DDC84?logo=android&logoColor=white)](https://developer.android.com/)
[![License](https://img.shields.io/badge/license-MIT-green)](https://choosealicense.com/licenses/mit/)
[![Release](https://img.shields.io/github/v/release/Ezeny1337/NextDumper?label=release&color=blue)](https://github.com/Ezeny1337/NextDumper/releases/)

[English](README.md)

NextDumper 会附加到运行中的 Android 游戏进程，从实际内存中定位 Unreal Engine 的对象数组、名称存储和反射布局，并导出一套可在外部进程中使用的 C++ SDK 与 JSON 元数据。

NextDumper 不依赖为某个引擎版本写死的偏移表。根地址、容器形态、`FName` 布局和反射结构都由运行时证据确定；没有足够证据时保留 `Unknown`、`Observed`、`Ambiguous` 或 `Partial`，而不是猜测一个可以生成产物的答案。生成的声明描述目标进程的内存布局，读取器只在消费者进程中运行，不会注入或链接进游戏。

> **ABI 必须与目标进程一致。** 64 位游戏使用 `arm64-v8a` 版本，32 位 ARM 游戏使用 `armeabi-v7a` 版本。

## 能做什么

- **定位对象与名称存储**：验证 `GUObjectArray`、`ObjObjects` 以及旧式 Array 名称表或 FName Pool；支持 fixed 与 chunked 对象容器，并区分普通符号路径与代码分析路径。
- **确定反射布局**：面向 UE 4.18–5.6 的 `UProperty`、`FProperty`、`FField`、`UStruct`、`UFunction`、`UEnum` 等结构族，通过运行时语义探测确定字段偏移和能力状态。
- **导出类型信息**：输出类、结构体、属性、函数、枚举、继承关系、字段偏移及函数入口 RVA，并按 UE 包拆分。
- **生成外部内存访问层**：`sdk/` 不只是静态布局描述，还包含由调用方提供读内存回调、可在消费者进程中直接使用的只读 C++17 读取运行时。
- **符号不足时的分析路径**：符号定位不充分时，用 ARM32/AArch64 反汇编补充根地址候选；32 位目标同时覆盖 A32 与 Thumb/Thumb-2。
- **有界读取与可诊断输出**：所有候选、采样和容器遍历都有预算；失败或证据不完整会体现在日志、诊断和产物状态中。
- **IDA 集成**：把反射类型导入 IDA，并为已验证的函数入口添加名称和注释。

## 外部内存访问层

生成目录里的 `sdk/Types/`、`sdk/Enums.hpp` 和 `sdk/Functions/` 是布局与反射描述；真正的对象查询、字段定位和值读取由 `sdk/Remote/` 中的头文件实现，并通过 `sdk/SDK.hpp`（或只包含读取器时使用 `sdk/Remote.hpp`）暴露。

这层运行时完全位于消费者进程中：

- 生成头文件兼容 C++17，无需链接 NextDumper，也没有第三方依赖；
- 消费者提供 `ReadMemoryCallback`（返回实际读取字节数，失败返回负值）、目标模块基址和可选的单次传输上限；
- 通过 `NextDumper::CreateRuntime(...)` 创建运行时，调用 `Initialize(moduleName)` 验证当前模块和绑定后再使用对象/字段视图；
- 可通过 `FindType` / `FindField` 查询反射描述，通过 `FindFirstObjectOfType`、`FindObjectsOfType` 等接口按类型或名称查找对象；增量扫描可使用 `ReadObject`、`ResolveObjectType`、`MatchType` 和 `Describe`；
- 字段读取通过生成描述完成，返回明确的 `ReadStatus`，不会把读取失败、权限不足或不支持的布局当作成功的零值。

运行时使用生成目标宽度的 `NextDumper::TargetAddress`，它不是消费者进程的本地指针，也不保证 native C++ ABI 兼容。请始终通过反射字段和读取接口访问目标内存，而不是依赖 `sizeof`、`offsetof` 或直接解引用。绑定契约变化时应整套替换生成的 `sdk/` 目录。

完整回调契约、支持的字段/容器类型、初始化流程和会话生命周期见 [外部 SDK 使用文档](docs/external-sdk.md)。

## 工作原理

```mermaid
flowchart TD
    A[目标进程] --> B[内存访问]
    B --> C[模块发现]
    C --> D[游戏 profile 匹配]
    D --> E[ELF 符号定位根地址]
    E -->|绑定失败| F[代码分析定位根地址]
    E --> G[绑定校验]
    F --> G
    G --> H[运行时反射布局解析]
    H --> I[反射采集]
    I --> J[对象槽 serial 分析]
    J --> K[只读运行时采样]
    K --> L[SDK、JSON 与诊断输出]
```

1. 找到目标进程中的 Unreal 模块（例如 `libUE4.so` 或 `libUnreal.so`）。
2. 匹配可选的编译期游戏 profile；没有匹配时使用自动发现和默认解码。
3. 从符号和 profile 收集对象数组、名称存储的根地址候选。符号不足或候选未通过时，转而分析模块映像中的代码读取链。
4. 根据对象存储、名称存储、容器字段关系和跨对象名称关联验证根与布局；有歧义或读取不完整时拒绝绑定或保留未决状态。
5. 在不依赖游戏版本号的条件下，以运行时证据解析 `UObject`、`UStruct`、`FField`/`FProperty`、`UFunction` 和 `UEnum` 布局。
6. 采集反射类型、属性、函数和枚举，生成只读外部访问层、按包拆分的 SDK 头文件和完整 JSON 元数据。

### 引擎覆盖与证据边界

反射布局按运行时证据选择，内置的结构族覆盖：

| 布局 | 兼容版本范围 |
| --- | --- |
| `UProperty` | 4.18–4.24 |
| `FProperty` | 4.25–4.27 |
| 带枚举 flags 的 `FProperty` | 4.26–4.27 |
| `FField` 显式 owner | 5.0 |
| 带枚举 package 的 `FField` 显式 owner | 5.1–5.2 |
| `FField` tagged owner | 5.3–5.4 |
| 新版反射布局 | 5.5–5.6 |

版本范围是**兼容范围**，不是检测出的精确版本。`runtime.json`、`manifest.json` 和 `sdk/EngineLayouts.hpp` 会记录本次实际验证出的布局族；没有独立版本证据时 `observed_version` 保持 `unknown`，选择原因和置信度也会一并导出。不同分支、定制构建和 Shipping 配置可能存在差异，诊断报告会指出失败的阶段，而不是把未验证的假设写进结果。

## 快速开始

需要 Android SDK（平台 `android-29` 或兼容版本）、NDK r26 及以上、CMake 3.22.1 和 Ninja，以及在设备上读取目标进程内存、写入输出目录的权限。

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk

# 默认构建 debug / arm64-v8a
./build.sh

# 构建 release 版 armeabi-v7a
./build.sh --mode release --abi armeabi-v7a --jobs 4
```

`release` 会启用 `-O2`、ThinLTO 和链接期剥离。其他选项（`--build-dir`、`--no-strip`、`--help`）由构建脚本提供；构建产物位于 `build/android-<abi>-<mode>/NextDumper`。

### 运行

```bash
./NextDumper -o <输出目录> -p <包名> [options]
```

先启动游戏，再在设备上运行 NextDumper。工具只通过合法的读取权限访问目标进程，不绕过平台安全限制。

| 参数 | 说明 |
| --- | --- |
| `-o`、`--output <dir>` | 日志和生成输出的可写目录，必填 |
| `-p`、`--package <name>` | 目标进程包名，必填 |
| `--force-analysis` | 丢弃符号定位得到的根，强制通过代码分析恢复根地址 |
| `--memory-log` | 额外写入 `NextDumper_*.memory.jsonl`，记录内存读取耗时 |
| `-h`、`--help` | 显示命令行帮助 |

## 输出

一次成功运行会生成以包名、会话时间戳和唯一 run ID 命名的目录：

```text
<输出目录>/com_example_game_20261220163000_<run-id>/
├── manifest.json           # 产物清单、状态、统计和存储能力摘要
├── runtime.json            # 运行时模块、绑定、布局与身份快照
├── diagnostics.json        # 反射、生成和兼容性诊断
├── reflection.json         # 反射分片索引
├── reflection/<Package>.json  # 按 UE 包拆分的反射记录
└── sdk/
    ├── SDK.hpp             # 聚合入口：布局声明 + 外部内存读取层
    ├── Remote.hpp          # 只包含外部内存读取器的入口
    ├── Remote/             # 读取器实现（回调、视图、字段、名称、容器）
    ├── Types/              # 反射出的类和结构体
    ├── Functions/          # 函数入口 RVA 与参数布局
    ├── Enums.hpp
    ├── EngineLayouts.hpp   # 运行时布局偏移和布局标记
    ├── Binding.hpp         # 已验证绑定与解码描述
    └── Metadata.hpp        # 运行时类型/枚举描述
```

`Types/` 与 `Functions/` 的每个分片都包含自身需要的依赖，既可单独包含，也可通过 `Types.hpp`、`Functions.hpp` 一次引入全部内容。更完整的文件说明见下表：

| 文件 | 内容 |
| --- | --- |
| `sdk/SDK.hpp` | C++ SDK 聚合入口，包含布局声明和外部内存访问层 |
| `sdk/Remote.hpp`、`sdk/Remote/` | 外部读取器聚合入口和实现，供消费者进程直接使用 |
| `sdk/BasicTypes.hpp` | SDK 基础类型、定长 opaque 存储包装和容器布局描述 |
| `sdk/EngineLayouts.hpp` | 本次选定的 Unreal 反射结构偏移；`-1` 表示未解析 |
| `sdk/Types/<Package>.hpp` | 单个包的类、结构体、继承关系和字段偏移 |
| `sdk/Functions/<Package>.hpp` | 单个包的反射函数入口 RVA 和参数布局 |
| `sdk/Binding.hpp` | 已验证的对象/名称根 RVA、容器布局和名称解码描述 |
| `sdk/Metadata.hpp` | 外部读取器使用的类型与枚举描述 |
| `reflection/<Package>.json` | 类型、属性、函数、枚举及字段存储证据的完整分片 |
| `reflection.json` | 分片索引、采集证据、生成信息和有界运行时采样 |
| `manifest.json` | 输出状态、解析统计、构建来源与存储能力摘要 |
| `diagnostics.json` | 反射与生成诊断、计数和省略样本说明 |
| `runtime.json` | 模块、绑定和反射布局快照；其中绝对地址仅在本次采集会话有效 |

日志和单独诊断报告写入同一输出目录：

```text
<输出目录>/NextDumper_20261220163000_<run-id>.log
<输出目录>/NextDumper_20261220163000_<run-id>.diagnosis.json
```

时间戳使用会话启动时的本地时间。若反射或 SDK 生成不完整，输出目录名会带有 `.partial`。

## 诊断与产物状态

`manifest.json` 分别记录 `reflection_status`、`sdk_status` 和总体状态。`Complete` 表示反射采集与 SDK 输出所需的文件均已写入，不代表每个容器的内部值都已展开：

- `schema_identity` 区分本次验证出的运行时布局与 profile 的兼容版本范围；没有独立证据时 `observed_version=unknown`。`core_evidence_complete` 与 `optional_coverage_complete` 分别记录核心 schema 和可选 subtype/尾部覆盖情况。
- `storage_capabilities` 统计 `opaque_fields`、`typed_opaque_fields`、`partial_containers` 和 `internals_fully_expanded`。定长 opaque 字段会保留反射得到的大小和语义，但不会展开内部内容；这本身不会让 SDK 变成 Partial，遗漏字段和布局警告才会。
- `external_runtime` 记录外部访问层的绑定、解码算法来源、名称样本覆盖、需要的根输入和未支持的解码位置。`supported` 只表示绑定所需解码已实现，消费者仍需检查 `Initialize` 与每次读取的状态。
- `object_identity` 记录对象槽 serial 布局的证据。证据不足时普通对象仍可读，但非空弱引用和委托目标解析会返回 `Unsupported`，而不是伪造身份保护。

| 状态 | 含义 |
| --- | --- |
| `Complete` | 反射采集和 SDK 输出完整，所有必需文件均已写入 |
| `Partial` | 反射采集或 SDK 输出有遗漏，目录名包含 `.partial` |
| `Failed` | 绑定、布局识别、反射或文件写入失败，输出可能缺失 |

| 退出码 | 含义 |
| --- | --- |
| `0` | 输出完整，或显示 `--help` |
| `1` | 运行时失败或某阶段未完成 |
| `2` | 命令行参数无效 |
| `3` | 反射采集或 SDK 输出不完整 |

每次运行还会尝试写入 `NextDumper_<时间戳>.diagnosis.json`。其中的 `session_status` 表示流程进行到哪一步，`compatibility_status` 给出兼容性结论；没有 profile 时根绑定失败会报告为 `ROOT_BINDING_NOT_VALIDATED`，这只表示根、布局或解码未通过校验，不代表检测到了加密。完整状态值和排查规则见诊断 JSON 及其 `findings[]`。

## 游戏 profile

自动发现会根据目标验证根地址、布局和已实现的名称算法（`Identity`、`ByteXor`、`LengthSchedule`）。编译期 profile 注册表默认为空；profile 只用于补充自动发现尚未覆盖的目标知识，提供的候选仍需通过运行时校验。

需要添加适配时，实现 `include/nextdumper/compat/GameProfile.hpp` 中的 `IGameProfile` 并在 `src/compat/GameProfiles.cpp` 注册：

```cpp
class ExampleGameProfile final : public nextdumper::compat::IGameProfile
{
public:
    std::string_view Id() const override { return "example-game"; }

    bool Matches(std::string_view packageName,
                 const nextdumper::module::ModuleImage &module) const override
    {
        return packageName == "com.example.game" && module.pointerWidth == 8;
    }

    nextdumper::binding::DecodePlan MakeDecodePlan(
        const nextdumper::memory::IMemorySource &,
        const nextdumper::module::ModuleImage &) const override
    {
        auto decode = nextdumper::binding::DecodePlan::Identity();
        decode.nameText = nextdumper::binding::NameTextDecoder::Builtin(
            {nextdumper::decoding::NameTextFamily::LengthSchedule, 0});
        return decode;
    }
};
```

| 接口 | 作用 | 仍需通过的校验 |
| --- | --- | --- |
| `Matches()` | 匹配包名、ABI 和模块 | 必须唯一；多个匹配时改用默认解码 |
| `LocateRoots()` | 补充对象数组或名称存储的根候选 | 仍需通过布局和取值校验 |
| `LayoutHints()` | 覆盖一个对象或名称容器的布局 | 只替代该容器的自动发现，运行时检查不变 |
| `MakeDecodePlan()` | 配置指针、计数、索引、`FName`、header 和名称文本解码器 | 解码结果仍需通过索引、名称和布局校验 |

只选择有当前目标构建证据支持的算法。内置算法和参数会导出到 SDK；尚未实现的算法可通过 `Custom(callback)` 显式提供，例如 `DecodePlan::PointerDecoder::Custom(callback)`。必要位置仍依赖自定义回调时，外部 SDK 会拒绝初始化，直到具备可导出的实现。`Matches()` 应尽量同时检查包名、ABI 和模块名；模块标识来自已映射的段而非内容哈希，包名匹配不能证明目标二进制与逆向样本完全相同。profile 回调只能通过只读的 `IMemorySource` 读取数据，解码配置会随会话保留，不要捕获短生命周期对象。

## IDA 导入

在 IDA 中运行 `tools/ida/nextdumper_import.py` 并选择 NextDumper 输出目录。导入器会写入 `NextDumper_IDA_types.h`，把反射出的字节布局类型导入 IDA 本地类型库，并为已验证的执行入口 RVA（以及 RVA 落在已加载镜像可执行段内的原生函数候选）添加名称和注释。

导入器不会把运行时堆地址写进静态镜像，也不会自动创建函数。超出 32 位 C 枚举范围的枚举值会保留在反射分片中，不写入生成的 IDA 头文件。输出不包含目标二进制的内容哈希；使用 RVA 标注前，请确认 IDA 打开的文件与本次采集的镜像一致。

## 已知限制

- 生成的读取器在消费者进程中只读目标地址，不会调用游戏函数。它不保证 native C++ ABI 兼容，请使用反射偏移和外部读取接口，而不是 `sizeof`、`offsetof` 或直接解引用。
- 反射布局的版本范围是兼容区间；未单独验证的版本、分支、ABI 或 `--force-analysis` 路径不能仅凭其他样本的成功推断。使用诊断报告定位失败阶段。
- 容器、`FText`、委托和部分对象引用可能以确定大小的 opaque/partial 存储表示。内部展开属于后续可选能力，不是当前布局发现和 SDK 生成的前置条件；产物会通过 `storage_capabilities` 如实报告覆盖范围。
- 运行时读取不是原子快照；`scan_complete` 只覆盖对象槽枚举。可选运行时采样有预算限制，读不到值不降低 SDK 完整性，也不代表具备 native ABI 兼容性。
- 对象槽 serial 身份需要足够的弱引用交叉证据；证据不足时依赖 serial 的解析会返回 `Unsupported`。部分容器元素布局和远程对象解析也可能尚未验证。
- 执行入口 RVA 不一定对应原始 C++ 业务逻辑；运行时读取、权限和进程稳定性由消费者自行保证。

## 反馈问题

遇到可复现的绑定、布局、反射、外部读取或输出问题时，请提交 [Issue](https://github.com/Ezeny1337/NextDumper/issues)，并尽量附上：

1. 使用的 commit 或 release。
2. Android 版本、设备 ABI，以及已知的目标 Unreal Engine 版本。
3. 实际命令和失败阶段。
4. 相关的 `NextDumper_*.log` 片段。
5. 可提供时的 `manifest.json`、`diagnostics.json` 和 `runtime.json`。
6. 简短复现步骤和预期结果。

上传前请移除凭据、私有二进制、专有资源以及任何无权分享的信息。

## 免责声明

NextDumper 仅面向获得授权的研究、调试、互操作和开发用途。使用者应自行确保拥有检查目标进程的合法授权，并遵守适用法律、许可证、平台规则和软件服务条款。不同引擎版本、分支、构建配置和 Shipping 进程之间的运行时布局可能存在差异；绑定成功不代表每个生成的字段或函数都完整，也不代表生成代码适合直接用于生产环境。本项目按现状提供，不作任何明示或默示保证；因使用、误用或无法使用本项目造成的损坏、数据丢失、服务中断或其他后果，维护者不承担责任。

## 许可证

NextDumper 基于 [MIT License](./LICENSE) 开源。
