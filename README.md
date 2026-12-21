# NextDumper

**Runtime Unreal Engine SDK generation and external-memory access for Android.**

[![Language](https://img.shields.io/badge/language-C%2B%2B20-00599C?logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Build system](https://img.shields.io/badge/build-CMake%20%7C%20Ninja-064F8C?logo=cmake&logoColor=white)](https://cmake.org/)
[![Platform](https://img.shields.io/badge/platform-Android-3DDC84?logo=android&logoColor=white)](https://developer.android.com/)
[![License](https://img.shields.io/badge/license-MIT-green)](https://choosealicense.com/licenses/mit/)
[![Release](https://img.shields.io/github/v/release/Ezeny1337/NextDumper?label=release&color=blue)](https://github.com/Ezeny1337/NextDumper/releases/)

[中文文档](README_zh.md)

NextDumper attaches to a running Android game, locates Unreal Engine's object array, name store, and reflection layout in live memory, and exports a C++ SDK and JSON metadata that can be used from an external process.

NextDumper does not rely on a fixed offset table for one engine build. Root addresses, container shapes, `FName` layout, and reflection structures are established from runtime evidence; when the evidence is insufficient, results remain `Unknown`, `Observed`, `Ambiguous`, or `Partial` instead of being guessed into a successful-looking artifact. Generated declarations describe target memory, and the reader runs only in the consumer process; nothing is injected into or linked into the game.

> **Match the target ABI.** Use the `arm64-v8a` build for 64-bit games and the `armeabi-v7a` build for 32-bit ARM games.

## What it provides

- **Object and name discovery** — validates `GUObjectArray`, `ObjObjects`, legacy Array name stores, and FName Pools. Both fixed and chunked object containers are supported, on the normal symbol path and the code-analysis path.
- **Reflection layout resolution** — targets UE 4.18–5.6 families including `UProperty`, `FProperty`, `FField`, `UStruct`, `UFunction`, and `UEnum`, resolving offsets and capability states through runtime semantic probes.
- **Type export** — writes classes, structs, properties, functions, enums, inheritance, field offsets, and function entry RVAs in shards split by UE package.
- **External-memory access layer** — `sdk/` is more than static layout declarations: it includes a header-only C++17 read-only runtime that runs in the consumer process against a caller-supplied memory-read callback.
- **Analysis Path** — ARM32 and AArch64 disassembly supplies root candidates when symbols are inadequate; 32-bit targets cover both A32 and Thumb/Thumb-2.
- **Bounded, diagnosable reads** — candidates, sampling, and container traversal have explicit budgets; failures and incomplete evidence are reported in logs, diagnostics, and artifact status.
- **IDA integration** — imports reflected types and labels validated function entries with names and comments.

## External-memory access layer

The `sdk/Types/`, `sdk/Enums.hpp`, and `sdk/Functions/` files describe layouts and reflection. Object lookup, field lookup, and value reads are implemented by the headers under `sdk/Remote/`, exposed through `sdk/SDK.hpp` or, for the reader alone, `sdk/Remote.hpp`.

The runtime lives entirely in the consumer process:

- Generated headers are C++17, require no NextDumper library or third-party dependencies, and are never linked into the target.
- The consumer supplies a `ReadMemoryCallback` (returning the number of bytes read, or a negative value on failure), the target module base, and an optional per-transfer limit.
- Create the runtime with `NextDumper::CreateRuntime(...)` and call `Initialize(moduleName)`. Check the result before using object or field views.
- Use `FindType` and `FindField` for reflection lookup, and `FindFirstObjectOfType`, `FindObjectsOfType`, or query-based searches for objects. For incremental scanning, use `ReadObject`, `ResolveObjectType`, `MatchType`, and `Describe`.
- Field reads follow the generated descriptors and return an explicit `ReadStatus`; missing access, read failures, and unsupported layouts are not reported as successful zero values.

The runtime uses `NextDumper::TargetAddress` at the target's pointer width. It is not a pointer in the consumer process, and native C++ ABI compatibility is not guaranteed. Access target memory through reflected fields and reader APIs rather than `sizeof`, `offsetof`, or direct dereferences. Replace the whole generated `sdk/` directory when its binding contract changes.

See the [external SDK guide](docs/external-sdk.md) for the callback contract, supported value families, initialization flow, and session lifetime.

## How it works

```mermaid
flowchart TD
    A[Target process] --> B[Memory access]
    B --> C[Module discovery]
    C --> D[Game profile matching]
    D --> E[Root location from ELF symbols]
    E -->|binding failed| F[Root location from code analysis]
    E --> G[Binding validation]
    F --> G
    G --> H[Runtime reflection layout resolution]
    H --> I[Reflection capture]
    I --> J[Object-slot serial analysis]
    J --> K[Bounded read-only runtime sampling]
    K --> L[SDK, JSON, and diagnostics output]
```

1. Locate the Unreal module in the target process, such as `libUE4.so` or `libUnreal.so`.
2. Match an optional compiled game profile; otherwise use automatic discovery and default decoding.
3. Collect object-array and name-store root candidates from symbols and the profile. When symbols are missing or candidates fail validation, recover roots by following read chains in the module's code.
4. Validate roots and layouts using object storage, name storage, container field relationships, and cross-object name association. Ambiguous candidates or incomplete reads reject binding or remain incomplete.
5. Resolve `UObject`, `UStruct`, `FField`/`FProperty`, `UFunction`, and `UEnum` layouts from runtime evidence instead of selecting by version number.
6. Capture reflected types, properties, functions, and enums, then emit the read-only external layer, per-package SDK headers, and complete JSON metadata.

### Engine coverage and evidence boundaries

Reflection layouts are selected from runtime evidence. The built-in structure families cover:

| Layout | Compatible version range |
| --- | --- |
| `UProperty` | 4.18–4.24 |
| `FProperty` | 4.25–4.27 |
| `FProperty` with enum flags | 4.26–4.27 |
| `FField` explicit owner | 5.0 |
| `FField` explicit owner with enum package | 5.1–5.2 |
| `FField` tagged owner | 5.3–5.4 |
| Modern reflection layout | 5.5–5.6 |

The version range is a **compatibility range**, not a detected engine version. `runtime.json`, `manifest.json`, and `sdk/EngineLayouts.hpp` record the layout family validated for this run; without independent version evidence, `observed_version` stays `unknown`, and selection reason and confidence are exported alongside it. Forks, custom builds, and shipping configurations can differ; the diagnosis report identifies the failing stage instead of writing an unverified assumption into the result.

## Getting started

You need Android SDK platform `android-29` or a compatible platform, NDK r26 or newer, CMake 3.22.1, Ninja, and permission to read the target process and write the output directory on the device.

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk

# Default debug build for arm64-v8a.
./build.sh

# Optimized release build for armeabi-v7a.
./build.sh --mode release --abi armeabi-v7a --jobs 4
```

The `release` mode enables `-O2`, ThinLTO, and linker stripping. The build script also exposes `--build-dir`, `--no-strip`, and `--help`; the executable is written to `build/android-<abi>-<mode>/NextDumper`.

### Run

```bash
./NextDumper -o <output-dir> -p <package-name> [options]
```

Start the game before running NextDumper on the device. The tool uses ordinary read permissions and does not bypass platform security restrictions.

| Option | Description |
| --- | --- |
| `-o`, `--output <dir>` | Writable directory for logs and generated files. Required. |
| `-p`, `--package <name>` | Target process package name. Required. |
| `--force-analysis` | Discard symbol-located roots and recover them from code analysis. |
| `--memory-log` | Also write `NextDumper_*.memory.jsonl` read-timing records. Off by default. |
| `-h`, `--help` | Show command-line help. |

## Output

A successful run creates a directory named after the package, session timestamp, and unique run ID:

```text
<output-dir>/com_example_game_20261220163000_<run-id>/
├── manifest.json           # inventory, status, statistics, storage capabilities
├── runtime.json            # module, binding, layout, and identity snapshot
├── diagnostics.json        # reflection, generation, and compatibility diagnostics
├── reflection.json         # reflection shard index
├── reflection/<Package>.json  # reflected records split by UE package
└── sdk/
    ├── SDK.hpp             # umbrella: layout declarations + external reader
    ├── Remote.hpp          # reader-only umbrella
    ├── Remote/             # reader implementation (callback, views, fields, names, containers)
    ├── Types/              # reflected classes and structs
    ├── Functions/          # function entry RVAs and parameter layouts
    ├── Enums.hpp
    ├── EngineLayouts.hpp   # runtime layout offsets and capability markers
    ├── Binding.hpp         # validated binding and decoder descriptors
    └── Metadata.hpp        # runtime type and enum descriptors
```

Each `Types/` and `Functions/` shard includes the dependencies it needs and can be included on its own; `Types.hpp` and `Functions.hpp` pull in all shards at once. The main files are:

| File | Contents |
| --- | --- |
| `sdk/SDK.hpp` | C++ SDK umbrella covering layout declarations and the external-memory reader |
| `sdk/Remote.hpp`, `sdk/Remote/` | Reader umbrella and implementation, used directly by the consumer process |
| `sdk/BasicTypes.hpp` | SDK primitives, fixed-size opaque storage wrappers, and container layout descriptions |
| `sdk/EngineLayouts.hpp` | Resolved Unreal reflection offsets; `-1` means unresolved for this target |
| `sdk/Types/<Package>.hpp` | Classes, structs, inheritance, and field offsets for one package |
| `sdk/Functions/<Package>.hpp` | Reflected function entry RVAs and parameter layouts for one package |
| `sdk/Binding.hpp` | Validated object/name root RVAs, container layouts, and name decoding descriptors |
| `sdk/Metadata.hpp` | Type and enum descriptors used by the external reader |
| `reflection/<Package>.json` | Complete reflection shard: types, properties, functions, enums, and storage evidence |
| `reflection.json` | Shard index, capture evidence, generation metadata, and bounded runtime samples |
| `manifest.json` | Output status, parse statistics, build provenance, and storage capability summary |
| `diagnostics.json` | Reflection and generation diagnostics, counters, and sample-omission references |
| `runtime.json` | Module, binding, and reflection-layout snapshot; absolute addresses are valid only for that captured session |

The session log and standalone diagnosis report are written to the same output directory:

```text
<output-dir>/NextDumper_20261220163000_<run-id>.log
<output-dir>/NextDumper_20261220163000_<run-id>.diagnosis.json
```

The timestamp uses local time when the session starts. Incomplete reflection or SDK generation adds `.partial` to the directory name.

## Diagnostics and artifact status

`manifest.json` records `reflection_status`, `sdk_status`, and the overall status separately. `Complete` means all files required by reflection capture and SDK output were written; it does not mean every container's internals were expanded:

- `schema_identity` separates the runtime-validated layout from the profile's compatibility range. Without independent evidence, `observed_version` is `unknown`. `core_evidence_complete` and `optional_coverage_complete` separately report required schema evidence and optional subtype/tail coverage.
- `storage_capabilities` reports `opaque_fields`, `typed_opaque_fields`, `partial_containers`, and `internals_fully_expanded`. Fixed-size opaque fields preserve their reflected size and semantics without expanding internals; opaque storage alone does not make the SDK partial — omitted fields and layout warnings do.
- `external_runtime` records the external layer's binding, decoder provenance, observed name coverage, required root inputs, and unsupported decoder slots. `supported` only means the required decoders are implemented; the consumer must still check `Initialize` and each read status.
- `object_identity` records the evidence for the object-slot serial layout. Without sufficient evidence, ordinary objects remain readable, but resolving non-null weak references and delegate targets returns `Unsupported` instead of inventing identity protection.

| Status | Meaning |
| --- | --- |
| `Complete` | Reflection capture and SDK output are complete; all required files were written. |
| `Partial` | Reflection capture or SDK output has omissions; the directory name contains `.partial`. |
| `Failed` | Binding, layout detection, reflection, or file writing failed; output may be missing. |

| Exit code | Meaning |
| --- | --- |
| `0` | Complete output, or `--help`. |
| `1` | Runtime failure or an incomplete stage. |
| `2` | Invalid command-line arguments. |
| `3` | Partial reflection capture or SDK output. |

Each run also attempts to write `NextDumper_<timestamp>.diagnosis.json`. `session_status` shows how far the run progressed, while `compatibility_status` gives the compatibility conclusion. Without a profile, a failed root binding is reported as `ROOT_BINDING_NOT_VALIDATED`; this means root, layout, or decoder validation failed, not that encryption was detected. Full status values and inspection rules are exported in the diagnostic JSON and its `findings[]`.

## Game profiles

Automatic discovery validates roots, layouts, and the implemented name codecs (`Identity`, `ByteXor`, `LengthSchedule`) against the target. The compiled profile registry is empty by default. Profiles only supplement target knowledge that automatic discovery does not cover; their candidates still pass runtime validation.

Implement `IGameProfile` from `include/nextdumper/compat/GameProfile.hpp` and register it in `src/compat/GameProfiles.cpp` when an override is needed:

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

| Hook | Purpose | Validation still required |
| --- | --- | --- |
| `Matches()` | Matches package, ABI, and module | Must be unique; multiple matches fall back to default decoding |
| `LocateRoots()` | Adds object-array or name-store root candidates | Candidates must pass layout and value validation |
| `LayoutHints()` | Overrides one object or name container's layout | Replaces automatic discovery for that container only; runtime checks still apply |
| `MakeDecodePlan()` | Configures pointer, count, index, `FName`, header, and name-text decoders | Decoded values must still pass index, name, and layout validation |

Select only codecs supported by evidence from the target build. Built-in algorithms and parameters are exported to the SDK; for an unimplemented algorithm, provide an explicit `Custom(callback)` factory such as `DecodePlan::PointerDecoder::Custom(callback)`. When a required location still depends on a custom callback, external SDK initialization returns `Unsupported` until an exportable implementation exists. `Matches()` should check package, ABI, and module name where possible. Module identity comes from mapped segments rather than a content hash, so a package match does not prove the target binary matches the sample. Profile callbacks receive only the read-only `IMemorySource`; the decode plan lasts for the session, so do not capture short-lived objects.

## IDA import

Run `tools/ida/nextdumper_import.py` from IDA and select a NextDumper output directory. The importer writes `NextDumper_IDA_types.h`, imports the reflected byte-layout types into IDA's local type library, and adds names and comments for validated execution entry RVAs and native function candidates whose RVA falls in an executable segment of the loaded image.

It does not write runtime heap addresses into the static image or create functions automatically. Enum values outside the 32-bit C enum range stay in the reflection shard instead of the generated IDA header. The output contains no target binary content hash; confirm that IDA opened the image captured by this run before relying on RVA annotations.

## Known limitations

- The generated reader runs in the consumer process and only reads target addresses; it does not call game functions. Native C++ ABI compatibility is not guaranteed. Use reflected offsets and reader APIs instead of `sizeof`, `offsetof`, or direct dereferences.
- Reflection version ranges are compatibility ranges. Success on one sample does not prove unvalidated versions, forks, ABIs, or the `--force-analysis` path. Use the diagnosis report to locate the failing stage.
- Containers, `FText`, delegates, and some object references may be represented as fixed-size opaque or partial storage. Expanding internals is an optional follow-up capability, not a prerequisite for layout discovery or SDK generation; `storage_capabilities` reports that coverage explicitly.
- Runtime reads are not an atomic snapshot. `scan_complete` covers object-slot enumeration only. Optional runtime sampling is bounded; missing values do not reduce SDK completeness or imply native ABI compatibility.
- Object-slot serial identity needs sufficient weak-reference evidence. Without it, serial-dependent resolution returns `Unsupported`. Some container element layouts and remote object resolution may also remain unverified.
- Execution entry RVAs do not necessarily correspond to original C++ business logic. Runtime reads, access permissions, and process stability remain the consumer's responsibility.

## Reporting issues

Open an [issue](https://github.com/Ezeny1337/NextDumper/issues) for a reproducible binding, layout, reflection, external-reader, or output problem. Include:

1. The commit or release used.
2. Android version, device ABI, and target Unreal Engine version if known.
3. The command line and failing stage.
4. The relevant `NextDumper_*.log` excerpt.
5. `manifest.json`, `diagnostics.json`, and `runtime.json` when available.
6. Short reproduction steps and the expected result.

Remove credentials, private binaries, proprietary assets, and any information you are not authorized to share before uploading logs or output.

## Disclaimer

NextDumper is provided for authorized research, debugging, interoperability, and development. You are responsible for obtaining permission to inspect the target process and for complying with applicable laws, licenses, platform rules, and software terms of service. Runtime layouts vary between engine versions, forks, build configurations, and shipping processes; successful binding does not guarantee that every generated field or function is complete or safe for production use. The project is provided without warranties, and the maintainers are not responsible for damage, data loss, service disruption, or misuse resulting from its use.

## License

NextDumper is licensed under the [MIT License](./LICENSE).
