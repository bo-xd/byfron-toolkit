# byfron-toolkit

analysis + research tools for the hyperion-protected roblox windows client
(`RobloxPlayerBeta.exe`). everything here came out of mapping the live client
— offsets and findings below are from build 0.751.x.

heads up: this is analysis tooling, not a cheat. the injector/spoof parts are
built but untested against a live session — read the notes before assuming
anything works. using executors or patched clients against roblox is on you
and your (alt) account.

## what's inside

**client analysis:**

- `integrity_model.cpp` — the checksum model: hashes all 273,577 function
  spans from `.pdata` (FNV-1a, <1s), then proves a single flipped byte in any
  function flags exactly one span. the "why naive patching gets caught" demo.
- `impfix_rebuild.cpp` — hyperion moved the import directory into its own
  `.impfix` section with shadow thunks. this walks it and rebuilds a clean
  import manifest (855 imports, 34 shadow→IAT records).
- `loader_dll_map.cpp` — maps the runtime DLL (`RobloxPlayerBeta.dll`,
  internally `loader.dll`): sections, exports (`run`), TLS callback, DllMain,
  imports, code/data survey of the 15.9MB `.byfron` section.
- `vm_locator.cpp` — MSVC RTTI chain walker: type descriptor → COL → vtable.
  resolves the engine class anchors (ScriptContext, DataModel,
  LuaSourceContainer, ...). sample output in `examples/`.
- `rbxoffsets.cpp` — parses/validates community offset dumps against the
  actual image (1002 property offsets / 297 classes checked).
- `offset_scanner.cpp` — AOB scanner with nibble wildcards (`4? B? ...`),
  every hit validated against `.pdata` function bounds. the auto-update core.

**emulation:**

- `byfron_emulator.cpp` — unicorn harness that runs hyperion code headless.
  survey mode classifies the runtime's 1,840 exception-dir functions; init
  mode replays the TLS-callback → DllMain chain and reports what each stage
  needs.
- `poc/emulator_poc.cpp` — the xxHash64 pipeline: the runtime's checksum
  constants located in code, wrapper entry resolved via the exception dir.

**components:**

- `spoof_layer.cpp` — clean-environment hook layer (MinHook):
  `IsDebuggerPresent` → 0, debug-port queries forged, own module filtered
  from both module-enumeration views.
- `injector.cpp` — classic LoadLibrary delivery.
- `hwid_spoof.cpp` — machine identity: dump / derive / apply (MachineGuid).
- `poc/injection_poc.cpp` — code caves: 28,338 caves / 4.8MB of alignment
  padding outside the integrity spans; a payload written there changes
  **zero** checksum spans.
- `vm/` — QEMU windows guest scaffold (unattended answer file, guest-side
  memory dumper, ISO injector).

## findings (short version)

- the shipped exe is packed: `.text` is encrypted on disk (entropy 8.00),
  the entry point sits in the `tempest` section (loader stub), and the import
  directory lives inside `.impfix` — not `.rdata`.
- the runtime is a separate shipped DLL (`RobloxPlayerBeta.dll`, internal
  name `loader.dll`) with one export (`run`) and a real TLS callback — the
  earliest init point.
- integrity coverage: every function body is spanned; inter-function padding
  is not. that padding is where a checksum-invisible payload goes.
- the runtime's checksum is xxHash64 (primes found in code); the wrapper is
  an 86KB obfuscated function driven by its own initialization chain.

## build

per-tool build flags are in each source header. analysis tools are plain
`g++ -std=c++17`; the windows components cross-compile with llvm-mingw or
build with MSVC (`spoof_layer` needs MinHook).

## license

MIT — see LICENSE.
