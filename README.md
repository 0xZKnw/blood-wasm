# blood-wasm

A sandboxed WebAssembly 1.0 (MVP subset) interpreter written in pure Blood
0.0.19. It decodes untrusted `.wasm` binaries with `load`, instantiates an
isolated `Instance` with `instantiate`, and executes exported functions with
`Instance.call` under bounded fuel, memory, stack, table, module, and output
limits.

The package has **no FFI, no host capabilities, and no dependencies**. A
WebAssembly module can only reach linear memory, globals, its own table, and
two host imports: `env.log(i32, i32)` and `env.notify(i32, i32)` (both returning
nothing). There is no filesystem, network, process, clock, randomness, or native
code access.

The repository is a Blood workspace with one package member, `wasm/`:

```
workspace.blood                    Workspace { members: ["wasm"] }
wasm/package.blood                 Package { name: "wasm", version: "0.1.0", src: "." }
wasm/wasm.blood                    Library implementation (namespace wasm)
wasm/wasm_tests.blood              Original 18 tests (464 assertions)
wasm/wasm_sandbox_tests.blood      17 audit/adversarial/fuzz tests (134 assertions)
Makefile                           check / test / test-debug / lint / clean
README.md                          This file
SECURITY.md                        Sandbox audit, findings, fixes, residual risks
LICENSE                            MIT
```

## Public API

```blood
namespace wasm

pub enum Trap { Unreachable, OutOfBounds, DivByZero, IntegerOverflow,
                InvalidConversion, CallStack, Undefined, TypeMismatch,
                NoMemory, BadFunction, BadIndirectCall, Fuel,
                StackUnderflow, Unsupported }
pub enum ErrorKind { BadMagic, BadVersion, Truncated, Malformed, Unsupported,
                     ImportNotAllowed, ImportType, MemoryLimit,
                     DataOutOfBounds, TableOutOfBounds, StartTrap, TooLarge }
pub struct Error { pub kind: ErrorKind, pub offset: u64, pub message: str }

pub fn load(bytes: [u8]) -> Module fails { Error }
pub fn instantiate(module: Module) -> Instance fails { Error }
pub fn instantiate_with_memory_limit(module: Module, max_pages_cap: u64) -> Instance fails { Error }

pub fn Instance.call(mut inst: Instance, name: str, args: [u64]) -> Option<u64> fails { Trap }
pub fn Instance.memory_len(inst: Instance) -> u64
pub fn Instance.has_memory(inst: Instance) -> bool
pub fn Instance.memory_write(mut inst: Instance, offset: u64, bytes: [u8]) -> bool
pub fn Instance.memory_read(inst: Instance, offset: u64, len: u64) -> Vec<u8>
pub fn Instance.logs(inst: Instance) -> str
pub fn Instance.notifications(inst: Instance) -> str
pub fn Instance.clear_logs(mut inst: Instance)
pub fn Instance.clear_notifications(mut inst: Instance)
pub fn Instance.fuel_left(inst: Instance) -> u64

pub const PAGE_SIZE: u64 = 65536
pub const MAX_PAGES: u64 = 256
pub const FUEL_PER_CALL: u64 = 2_000_000
pub const MAX_CALL_DEPTH: u64 = 256
pub const INPUT_OFFSET: u64 = 65536
```

Additional public limit constants (all additive; existing names and enum
variants are unchanged):

| Constant | Value | Meaning |
|---|---:|---|
| `MAX_MODULE_BYTES` | 4,194,304 (4 MiB) | Maximum accepted `.wasm` input size. |
| `MAX_TYPE_ARITY` | 512 | Maximum parameters or results in one function type. |
| `MAX_LOCALS` | 4,096 | Maximum locals (parameters + declarations) in one function. |
| `MAX_BLOCK_DEPTH` | 1,024 | Maximum structured-control nesting including the function body. |
| `MAX_BODY_BYTES` | 1,048,576 (1 MiB) | Maximum encoded bytes in one function body. |
| `MAX_TOTAL_OPS` | 262,144 | Maximum decoded instructions across all function bodies. |
| `MAX_TABLE_SIZE` | 100,000 | Maximum table elements (and one element segment). |
| `MAX_VALUE_STACK` | 65,536 | Maximum operand-stack values. |
| `MAX_LABEL_STACK` | 8,192 | Maximum active structured-control labels across frames. |
| `MAX_ACTIVE_LOCALS` | 65,536 | Maximum active locals across frames. |
| `MAX_LOG_BYTES` | 65,536 (64 KiB) | Maximum accumulated bytes for `env.log`, separately for `env.notify`. |

`instantiate_with_memory_limit(module, max_pages_cap)` is an additive helper for
embedders that want a smaller per-instance memory ceiling than `MAX_PAGES`
(clamped to `MAX_PAGES`). A module whose initial memory exceeds the effective
cap fails with `ErrorKind.MemoryLimit`; `memory.grow` never exceeds
`min(declared maximum, cap)`.

### Value ABI

Raw values travel as `u64` bits:

- `i32` occupies the low 32 bits (zero-extended).
- `i64` / `f64` use all 64 bits (`f64` is its IEEE-754 bit pattern).
- `f32` occupies the low 32 bits of the `u64` (IEEE-754 bit pattern).

`Instance.call` returns `Some(bits)` on success; void functions return `Some(0)`.
A multi-result function returns its first result through this ABI. Missing
exports fail `Trap.Undefined`; non-function exports or wrong argument counts fail
`Trap.TypeMismatch`.

Value helpers: `pack_i32`, `unpack_i32`, `pack_f32`, `unpack_f32`, `pack_f64`,
`unpack_f64`, `pack_u32_pair`, `unpack_hi_u32`, `unpack_lo_u32`.

### Plugin ABI (`transform`)

The conventional plugin exports `transform(ptr: i32, len: i32) -> i64`, takes
input bytes at `INPUT_OFFSET` (65536, so its memory needs at least 2 pages), and
returns `(out_ptr << 32) | out_len`. Use `pack_u32_pair` / `unpack_hi_u32` /
`unpack_lo_u32` to build and decode the result.

### Embedding example

```blood
namespace host

pub fn run_plugin(wasm_bytes: [u8], input: str) -> str fails { wasm.Error, wasm.Trap } {
    let module = wasm.load(wasm_bytes)?
    // Optional: instantiate_with_memory_limit(module, 16) to cap this plugin at 1 MiB.
    let inst = wasm.instantiate(module)?
    if !inst.has_memory() { return "" }

    let raw = std.bytes.of_str(input)
    if !inst.memory_write(wasm.INPUT_OFFSET, raw.view_of()) {
        return "" // input does not fit in plugin memory
    }

    let packed = inst.call("transform", [
        wasm.pack_i32(wasm.INPUT_OFFSET.to_i32()),
        wasm.pack_i32(raw.len().to_i32()),
    ]) ?? 0u64

    let out_ptr = wasm.unpack_hi_u32(packed)
    let out_len = wasm.unpack_lo_u32(packed)
    let out = inst.memory_read(out_ptr.to_u64(), out_len.to_u64())
    std.text.from_utf8_lossy(out.view_of())
}
```

Callers normally catch `wasm.Error` around `load`/`instantiate` and `wasm.Trap`
around `Instance.call`. `Instance.logs()` / `Instance.notifications()` expose
host-log output (each buffer capped at 64 KiB); `clear_logs()` and
`clear_notifications()` reset them. Fuel is reset to `FUEL_PER_CALL` for each
`Instance.call` and for the module `start` function; `fuel_left()` reports the
remaining budget after a call or start.

## Using the package from another workspace

Blood 0.0.19 workspace members must be directories inside the consuming
workspace. Copy or vendor `wasm/` into the workspace and list it as a member:

```blood
// workspace.blood
Workspace {
    members: ["app", "wasm"]
}
```

```blood
// app/package.blood
Package {
    name: "app"
    entry: "app.main"
    deps: [Dep { name: "wasm" }]
}
```

No capability grants, FFI flags, or services are needed.

## Supported WebAssembly subset

Supported:

- Binary header/version and standard sections: type, import, function, table,
  memory, global, export, start, element, code, data, data count, custom
  sections (skipped). Duplicate, unknown, and out-of-order sections are rejected.
- Value types `i32`, `i64`, `f32`, `f64`; multi-value block types via type index.
- Structured control flow: `block`, `loop`, `if`/`else`, `br`, `br_if`,
  `br_table`, `return`, `call`, `call_indirect` (single funcref table, exact
  signature check), `drop`, untyped and typed `select` (typed list validated).
- Locals/globals (`local.get/set/tee`, `global.get/set`; immutable globals trap
  `TypeMismatch` on `global.set`), all MVP numeric/comparison/conversion
  instructions, sign-extension operators, saturating truncations (`0xFC 0..7`),
  and bulk memory `memory.copy` / `memory.fill` (`0xFC 10, 11`).
- Linear memory with `memory.size`, `memory.grow`, loads/stores with static
  offset, active and passive data segments (passive segments are accepted and
  ignored because `memory.init` is unsupported).
- Active element segments (flags 0) in one funcref table; active/passive data
  segments (flags 0, 1, 2).
- Host imports `env.log(i32, i32) -> ()` and `env.notify(i32, i32) -> ()` only.
  Both clamp ranges to memory, decode lossy UTF-8, charge fuel per byte, and cap
  accumulated output at `MAX_LOG_BYTES`.

Not supported (rejected at load or trap `Trap.Unsupported` when called):

- WASI, any other import module/name/signature, table/memory/global imports.
- Reference types (beyond funcref tables), `table.get/set/grow`, multiple tables
  or memories, memory64, SIMD, threads/atomics, tail calls, exceptions, GC.
- `memory.init`, `data.drop`, passive element segments, `global.get` in constant
  expressions, reference constants, non-zero table/memory indexes.
- Full WebAssembly type/validation semantics: **body decoding is structural,
  not a full stack-type validator**. Ill-typed modules may load and then trap at
  runtime (e.g. `StackUnderflow`, `TypeMismatch`) or compute in-sandbox values.
  Isolation does not depend on module well-typedness; see `SECURITY.md`.

## Tests and performance

Requirements: Blood 0.0.19 at `~/.blood/bin/blood` (override with
`make BLOOD=/path/to/blood ...`).

```sh
make check       # blood check wasm
make test        # blood test wasm --release (35 tests, 598 assertions)
make test-debug  # blood test wasm (debug/native engine)
make lint        # blood lint wasm (currently 0 findings)
make clean       # remove .blood caches and target/
```

- `wasm/wasm_tests.blood`: the original 18 tests with 464 assertions covering
  decoding errors, arithmetic/conversions/floats, control flow, memory,
  globals, imports, start, traps, fuel, call_indirect, recursion, and the demo
  `transform` plugin.
- `wasm/wasm_sandbox_tests.blood`: 17 adversarial/regression tests with 134
  assertions covering the audit findings, resource caps, host-import caps and
  clamping, fuel charging, memory ceilings, runtime stack/label/local bounds,
  and deterministic fuzzing (2,000 random/magic-prefixed inputs, 800
  bit-flip/truncate/extend mutations, 166 truncated valid-module prefixes, and
  extensions of valid modules).

On the audit machine, `make test` (release, all 35 tests including fuzzing and
a 128 KiB dynamically built deep-stack module) completes in roughly 0.7–1.3
seconds; the 2,000-case random fuzz alone is well under a second. Loading and
calling the small demo plugin is not a bottleneck compared with test
compilation/startup. Fuel is the runtime cost bound: one call runs at most
`FUEL_PER_CALL` (2,000,000) instruction/work units before trapping.

## Caveats

- Blood 0.0.19 is pre-alpha; the interpreter is pure Blood and inherits the
  correctness and performance characteristics of the Blood language/runtime.
- This is an interpreter, not a JIT or formally verified engine.
- The loader validates structure and indexes, not full operand-stack types.
- Memory is capped at 16 MiB per instance by default (256 pages); host code
  should still cap plugin bytes, manifest size, invocation frequency, and output
  size, and invoke plugins only on explicit user action.
- `env.log` / `env.notify` output is untrusted plugin data intended for display
  in a bounded UI; each buffer holds at most 64 KiB, and truncation may leave up
  to two unused bytes at a UTF-8 character boundary. Clear buffers between uses
  if output should not persist.
- See `SECURITY.md` for the threat model, audit findings, regression tests, and
  residual risks.
