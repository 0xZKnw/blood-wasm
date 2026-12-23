# blood-wasm security & sandbox audit

Date: 2026-12-23
Scope: `wasm/wasm.blood` and its test suite in this repository,
with read-only review of the Obsidian Blood host integration (`run_plugin` /
`load_plugins`; not modified by this audit).
Toolchain: Blood 0.0.19 pre-alpha (`~/.blood/bin/blood`).

## Threat model

Untrusted plugin authors supply arbitrary `.wasm` bytes and a manifest. The host
application loads, instantiates, and calls an exported function (typically
`transform(i32 ptr, i32 len) -> i64`) in a fresh `Instance`, with input bytes at
`INPUT_OFFSET` (65536), then reads a bounded output window from linear memory.

The interpreter is pure Blood with no FFI and no capabilities. Sandbox isolation
rests on five properties:

1. **Never trap the host**: arbitrary byte slices and malformed modules must
   produce only `wasm.Error` or `wasm.Trap`, never a Blood runtime trap
   (`bounds_check`, `integer_overflow`, division, allocation/assert failure).
2. **No host capability escape**: only `env.log` and `env.notify` with signature
   `(i32, i32) -> ()` are reachable; no filesystem, network, process, clock,
   randomness, or native code.
3. **Bounded resources**: fuel, memory pages, call depth, operand/label/locals
   stacks, tables, module size, decoded instructions/ops, parser nesting, log
   buffers, and host-import decode work.
4. **Malformed/adversarial modules** are rejected cleanly or trap cleanly; all
   indexing and arithmetic on untrusted values is checked.
5. **Host-side glue** enforces file/manifest/invocation/output limits.

Non-goals: WASI, native/WASI isolation, formal verification, constant-time or
microarchitectural side-channel resistance, JIT hardening, and protecting a host
that deliberately forwards capabilities into plugins outside this API.

## Audit method

- Line-by-line review of loader, decoder, validator, interpreter loop, memory,
  host imports, instantiation, and public `Instance` methods.
- Crafted modules for suspected traps and arithmetic/stack edge cases,
  confirmed against the pre-fix file before changing code.
- Deterministic adversarial test suite (`wasm/wasm_sandbox_tests.blood`) with
  exact-error/trap/fuel assertions plus fuzz-style probes wrapped so any Blood
  runtime trap fails the test process.
- Deterministic xorshift64 PRNG fuzzing:
  - 2,000 varied-length inputs (random bytes plus valid wasm header + random
    section bytes, lengths 8–188; every 11th input is unstructured 0–47 bytes).
  - 800 bit-flip / byte-overwrite / truncation / extension mutations across
    five valid base modules (`M_RET7`, `M_GROW_CAP`, `M_BR_ARITY`, `M_LOG_SAY`,
    `M_MEM_BULK_BIG`).
  - 166 prefixes covering every truncation length of three valid modules, plus
    extension of a valid module.
  - Every input goes through `load`; loaded modules go through `instantiate`;
    instantiated modules have known exports called with bounded args. All
    failures are caught as `wasm.Error` or `wasm.Trap`.
- Additional stress runs (not committed; temporary test) with 12,000 more
  random/header-framed inputs and 1,200 mutations of log, memory, start-spin,
  and malformed-return modules: no host traps (finished in <1 s release).
- Full suite: `make check`, `make test` (release), `make test-debug`,
  `make lint` all green; 35 tests / 598 assertions (18 original tests / 464
  assertions kept intact + 17 audit tests / 134 assertions).

## Findings and fixes

### F1 — High — Host trap: section-boundary underflow in `load`

**Before:** `Decoder.u8()` bounded reads by module end, not by section end.
Section decoders computed `sec_end - d.pos`; a section whose declared size was
smaller than the bytes its decoder consumed moved `d.pos` past `sec_end`,
causing checked-subtraction underflow. Repro bytes:
`00asm 01 00 00 00 01 00 01` (type section size 0 followed by count byte `01`)
trapped the host at `decode_section_types` (`integer_overflow`), confirmed
before the fix. The same class existed for function bodies (`body_end - d.pos`)
and name bounds.

**Fix:** `Decoder` now carries a `limit`. `u8()` never reads at/after `limit`.
`load` sets `limit = sec_end` for each section and restores it; code-body
decoding sets `limit = body_end` per function body and restores it. All reads
now fail as typed `Truncated`/`Malformed` before any subtraction can underflow.
Name bounds also use `limit`.

**Regression tests:** `regression: section boundary underflow in load is a
clean error`; fuzz tests.

### F2 — High — Host trap: return-result copy ignored the frame stack base

**Before:** The return path checked `stack.len() < mut_nres` then wrote
`stack[mut_sbase + i]`. With a malformed (ill-typed) function returning 1 value
on an empty stack, called while the caller had one operand (`stack_base = 1`),
the check passed (`1 < 1` false) and `stack[1] = ...` on a length-1 vector
trapped the host (`bounds_check`). Confirmed with a 43-byte module whose
`main` pushes one value, calls an empty `() -> i32` function, and returns.

**Fix:** Return requires `stack.len() >= mut_sbase` and
`stack.len() - mut_sbase >= mut_nres`, otherwise `Trap.StackUnderflow`, before
charging/copying/truncating.

**Regression test:** `regression: malformed return stack effect traps
StackUnderflow, not host bounds`; fuzz tests.

### F3 — High — Loader had no hard resource ceilings (DoS / memory amplification)

**Before:** `load` copied and accepted arbitrarily large modules (host glue
capped 8 MiB, library did not). Counts were only indirectly bounded by
remaining section bytes; there was no cap on decoded instructions (small NOP /
const bodies expand ~16–32× into `Op` vectors), no block-nesting cap (`ctrls`
grew with `block`/`loop`/`if`), no `br_table` total cap, no typed-select count
cap, locals allowed up to 100,000 per function, table `max` was unchecked,
data/element segment bounds were only checked at instantiation, section order
was not enforced, and multiple memory/table imports without a local section
bypassed the one-memory/one-table checks.

**Fix:** Added public and private ceilings enforced **before** allocation/loops:

- Module bytes ≤ 4 MiB (`MAX_MODULE_BYTES`), checked before `to_vec()`.
- Types ≤ 1024; type params/results ≤ 512 each (`MAX_TYPE_ARITY`).
- Imports ≤ 256; functions ≤ 4096 (including imports); globals ≤ 1024;
  exports ≤ 1024; element segments ≤ 1024 with ≤ 262,144 total entries and
  ≤ `MAX_TABLE_SIZE` per segment; data segments ≤ 1024; names ≤ 64 KiB.
- Locals ≤ 4,096 per function (`MAX_LOCALS`) and ≤ 4,096 local declarations.
- Function body ≤ 1 MiB (`MAX_BODY_BYTES`); ≤ 131,072 ops per function and
  ≤ 262,144 decoded ops per module (`MAX_TOTAL_OPS`); `br_table` entries
  ≤ 65,536 total; block nesting ≤ 1,024 including the function body
  (`MAX_BLOCK_DEPTH`).
- Table `min` and `max` (including imported tables) ≤ 100,000
  (`MAX_TABLE_SIZE`). Memory `min` ≤ 256 pages (`MAX_PAGES`); declared memory
  `max` above 256 is clamped to 256 at load/instantiate.
- Sections must be in standard order (`1..9`, data-count `12`, code `10`,
  data `11`); duplicate/unknown sections rejected as before.
- Active data/element segment bounds are validated at `load` against initial
  memory/table minima (`DataOutOfBounds` / `TableOutOfBounds`).
- `validate_module` rejects multiple tables/memories regardless of how imports
  were split, and checks total function/global caps.

**Regression tests:** `loader caps huge counts, body sizes, br_tables and
nesting with TooLarge` (0xFFFFFFFF counts for types, imports, functions,
exports, globals, elements, data segments, locals, declarations, body size,
`br_table`, typed select, plus dynamic over-depth module);
`loader validates limits, indexes, names and data/element bounds`;
`loader rejects oversized modules before copying or parsing`; fuzz tests.

### F4 — High — Unbounded runtime stacks / labels / active locals (memory DoS)

**Before:** Fuel bounded instruction count but not memory growth per
instruction. Between 2,000,000 fuel and the 256-frame cap, a module could push
up to ~2M operand values (~16 MB), retain nested labels across frames (tens of
MiB), and allocate up to 100,000 locals per activation (~200 MB across 256
frames), all within one call.

**Fix:** Enforced runtime ceilings, trapping `Trap.CallStack` (no `Trap` variants
added, preserving downstream exhaustive matches):

- `MAX_VALUE_STACK` = 65,536 values; loop top traps before executing with a
  full stack (one transient push can reach the cap).
- `MAX_LABEL_STACK` = 8,192 labels across frames; checked at the loop top and
  before every label push (entry, call, block, loop, if).
- `MAX_ACTIVE_LOCALS` = 65,536 locals across frames; entry and call setup check
  the new total before pushing locals.
- Call depth remains 256 activations; value/label/locals checks are independent
  and trigger earlier when applicable.

**Regression test:** `runtime value stack, label stack and active locals are
bounded` (dynamically built 128 KiB module pushing 65,536 consts, recursive
4000-local module, recursive 64-blocks-per-frame module; each traps
`CallStack` with fuel left).

### F5 — High — Host `env.log` / `env.notify` output and decode work unbounded

**Before:** Every import call appended lossy UTF-8 text to an unbounded `str`;
a loop burned only one fuel per `call` instruction while appending up to the
whole linear memory per call (and lossy decoding can expand invalid bytes up
to 3×), exhausting host memory with a handful/kilo of calls. Range clamping and
masking for negative `i32` pointers/lengths were already overflow-safe, and no
memory was safe, but neither output size nor decode work was bounded.

**Fix:**

- Per-buffer cap `MAX_LOG_BYTES` = 65,536 bytes for `logs` and separately for
  `notifications`; once full, extra output is dropped.
- Each call charges fuel `n + 1` where `n` is the clamped in-memory range
  length, before decoding; if fuel is insufficient it traps `Fuel` and sets
  fuel to 0.
- Decoding reads at most `min(n, remaining_cap)` bytes, so transient decode
  allocation is ≤ 3 × 64 KiB; if the decoded text exceeds the remaining cap it
  is truncated at a UTF-8 character boundary with
  `std.text.floor_char_boundary` (never splitting a code point; may leave 0–2
  bytes of headroom).
- Empty/no-memory ranges return before slicing; zero-length and out-of-range
  `(ptr, len)` remain safe, including `-1`/overflowing `i32` values.

**Regression tests:** `host log/notify clamp ranges, charge fuel and cap
accumulated output`; `host log loop stops at cap and burns fuel instead of
growing memory`; `host log truncates on a UTF-8 character boundary at the cap`.

### F6 — Medium — Fuel budget did not cover work proportional to data/arity

**Before:** One fuel unit covered instructions whose real work could scale:
`memory.copy`/`memory.fill` copied up to 16 MiB for 1 fuel; host imports
decoded up to 16 MiB for 1 fuel; `br`/`br_if`/`br_table`/`return` copied
result arity values; call setup zero-initialized locals and copied params;
return copied results; `memory.grow` zero-filled pages; `call_indirect`
compared up to 2×512 parameter/result types. Worst-case amplification was
thousands of host operations per fuel unit.

**Fix:** Added `charge(inst, amount)` (subtracts fuel or sets fuel to 0 and
traps `Fuel`), applied to:

- `memory.copy` / `memory.fill`: charge `n` bytes after bounds checks.
- Host imports: charge `n + 1` (see F5).
- `do_branch`: charge label `arity` before copying.
- Function return: charge result count before copying; call setup: charge
  callee `local_count` (params + declared locals); top-level entry: charge
  `local_count`.
- `memory.grow`: charge `delta` pages before resizing.
- `call_indirect` signature comparison: charge `params.len() + results.len()`
  when lengths match (the only case that runs comparison loops).

Every fetched instruction still decrements 1 fuel; `start` runs under the same
`FUEL_PER_CALL` budget (spin start fails `ErrorKind.StartTrap`).

**Regression tests:** `bulk memory.copy and memory.fill charge fuel per byte`;
`fuel accounts for locals setup, return copies, arity copies and start`;
`adversarial control flow traps instead of corrupting the host` (call_indirect
mismatch leaves exactly `FUEL_PER_CALL - 130`);
`host log/notify ... charge fuel ...`.

### F7 — Low / defense-in-depth — `return` label arithmetic guard

**Before:** `0x0f return` computed `(labels.len() - 1) - mut_labbase` without
an explicit check. Structured decoding makes `labels.len() > mut_labbase` an
invariant (not known reachable), but an invariant break would be a host
underflow trap.

**Fix:** Guard `labels.len() <= mut_labbase` → `Trap.StackUnderflow`.

**Regression covered by:** control-flow tests, `runtime value stack, label
stack and active locals are bounded`, fuzz tests.

### Verified safe (no code change needed) / tests added

- **`memory_write` / `memory_read` overflow:** already checked
  `offset > len || n > len - offset` and `offset >= len` before subtraction;
  tests now cover `std.u64.MAX`, `std.u64.MAX - 1`, end-of-memory straddles, and
  `len = std.u64.MAX`: `memory_write and memory_read reject overflowing offsets
  cleanly`.
- **Host import negative/overflow ranges:** `(ptr, len)` masked to `u32` and
  clamped with min/available arithmetic (no `ptr + len` overflow); tested with
  `-1`, `0x7fffffff`, and out-of-memory pointers in the host log/notify tests.
- **UTF-8 names:** loader already validated names via
  `std.text.from_utf8_slice`; added explicit rejection test
  (`M_BAD_UTF8_NAME`) and 64 KiB name cap.
- **Hashing / name comparisons:** `wasm.blood` does not use `Map`, `Set`, or
  hashing. Export lookup is a linear scan bounded by `MAX_EXPORTS = 1024` and
  total module bytes; string comparisons are byte-safe Blood `str ==`.
  No HashDoS surface.
- **Import surface:** only `(module == "env", name == "log" | "notify",
  params == [i32, i32], results == [])` gets a non-zero `host_kind`; all other
  imports fail at `load` (Malformed/Import) or `instantiate`
  (`ImportNotAllowed`/`ImportType`). Table/memory/global imports are rejected at
  instantiation.
- **Start function:** type-checked `() -> ()`, runs once under fresh fuel; traps
  become `ErrorKind.StartTrap` (tested with spin start).
- **Floating-point safety:** integer overflow is wrapped only in explicit
  `@overflow(wrap)` helpers; division/remainder check zero and `MIN / -1`;
  checked shifts mask counts; float-to-int trapping conversions bounds-check
  NaN/infinity/edges; saturating truncations rely on Blood's saturating casts
  (covered in debug and release). No NaN payload is used as a bounds/index
  value; NaN comparisons follow IEEE; `f32/f64 min/max` match WebAssembly
  NaN/-0 behavior in original tests.
- **Data/element/file-size interactions:** active segment bounds checked at
  load and again defensively at instantiation; module clone peak bounded by
  module/op caps; memory cap 16 MiB per instance.

## Limits summary (enforced)

| Resource | Limit | Constant |
|---|---:|---|
| Module bytes | 4 MiB | `MAX_MODULE_BYTES` |
| Function body bytes | 1 MiB | `MAX_BODY_BYTES` |
| Decoded ops per function / module | 131,072 / 262,144 | private / `MAX_TOTAL_OPS` |
| Types / imports / functions / globals / exports | 1024 / 256 / 4096 / 1024 / 1024 | private |
| Type arity (params or results) | 512 | `MAX_TYPE_ARITY` |
| Block nesting (with body) | 1024 | `MAX_BLOCK_DEPTH` |
| Locals per function / active across frames | 4,096 / 65,536 | `MAX_LOCALS` / `MAX_ACTIVE_LOCALS` |
| br_table entries (module) | 65,536 | private |
| Table elements | 100,000 | `MAX_TABLE_SIZE` |
| Linear memory | 256 pages = 16 MiB default | `MAX_PAGES` (or `instantiate_with_memory_limit` cap) |
| Fuel per call / start | 2,000,000 work units | `FUEL_PER_CALL` |
| Call depth | 256 activations | `MAX_CALL_DEPTH` |
| Operand stack values | 65,536 | `MAX_VALUE_STACK` |
| Active labels | 8,192 | `MAX_LABEL_STACK` |
| Accumulated log / notify bytes (each) | 64 KiB | `MAX_LOG_BYTES` |
| Name bytes | 64 KiB | private |
| Element segments / data segments | 1024 / 1024 | private |

## Residual risks, non-goals, and host guidance

- **Blood 0.0.19 is pre-alpha.** Memory safety and runtime behavior ultimately
  depend on the Blood compiler/runtime. This audit tests the sandbox logic, not
  the correctness of the Blood toolchain.
- **Not a full WebAssembly validator.** Function bodies are structurally
  decoded and all indexes/immediates are validated, but operand-stack typing is
  not checked. Ill-typed modules can load; they should trap as `wasm.Trap`
  rather than host-trap (audited and fuzzed), but they are not spec-rejected
  like a conforming engine. This is not a safety boundary, only a conformance
  limitation.
- **Not formally verified / not a JIT.** No proof of interpreter correctness;
  no native code generation. Timing side channels and Spectre-class attacks are
  out of scope (plugins also have no clock/time import).
- **Memory can still reach 16 MiB per instance** with default
  `instantiate`. Create fresh instances per invocation, drop them promptly, and
  use `instantiate_with_memory_limit(module, n)` for tighter host memory
  budgets. Initial memory allocation (up to 16 MiB) happens at instantiation;
  `memory.grow` beyond the cap returns `-1` (never traps/allocates past cap).
- **Fuel is CPU time, not wall-clock time.** One `Instance.call` can consume up
  to 2,000,000 fuel units (~a bounded amount of interpreter work, including
  charged byte/arity copies). Invoke only on explicit user action and consider
  a UI/background strategy if strict latency is needed. `start` also consumes
  up to one full fuel budget.
- **Host-side glue still owns outer limits.** The Obsidian Blood integration
  snapshot audited (outside this repo, not modified) enforces: at most 64
  plugins, manifest ≤ 64 KiB, simple entry filename (no `/`, `\`, `..`, leading
  `/`), wasm file stat size > 0 and ≤ 8,388,608 bytes (plus a ≤ 8,100,000 byte
  check after read), output `out_len` ≤ 8,000,000, fresh instance per
  invocation, `memory_write` failure on too-large input, and explicit command
  invocation. Residual host concerns to keep in mind:
  - `stat` then `Fs.read` is TOCTOU: a concurrently growing file could be read
    beyond the stat size before `load` rejects it at 4 MiB, so the host should
    check `bytes.len()` after reading (and ideally read with a cap).
  - Input/note size is limited by plugin memory via `memory_write`; very large
    notes simply fail cleanly.
  - `logs()`/`notifications()` return owned copies (≤ 64 KiB each); display
    them as untrusted text and clear between runs if persistence is unwanted.
  - Plugin load errors/traps are surfaced as status strings; no plugin output
    is executed, parsed as markup, or written to disk without host action.
- **Log marker:** overflow output is dropped/truncated at a UTF-8 boundary
  without a marker; consumers cannot distinguish truncation except by length
  reaching `MAX_LOG_BYTES` (or 1–2 bytes below due to code-point boundary).
  Clear and re-call if a full diagnostic matters.
- **Multi-value ABI:** `Instance.call` exposes only the first result value;
  multi-value blocks/functions work internally and in original tests, but the
  host ABI is single-`u64`. Plugin authors must not rely on extra results.
- **No WASI / no capability imports beyond log/notify.** Do not extend the
  import whitelist without a new security review.

## Audit result

All confirmed host-trap and DoS findings (F1–F6) are fixed with regression
tests; F7 is defensive. `make check`, `make test` (release and debug), and
`make lint` pass: 35 tests, 598 assertions (464 original + 134 audit), 0 lint
findings. Deterministic fuzzing (2,000 random + 800 mutated + 166 truncated +
extension cases) and the extra 13,200-case stress run produced no Blood runtime
traps, and all resource-exhaustion modules terminate with clean `Error`/`Trap`
results.
