# byfron-toolkit

analysis + research tools for the hyperion-protected roblox windows client
(`RobloxPlayerBeta.exe`). everything here came out of actually mapping the
live client — offsets and findings below are from build 0.751.x and were
cross-checked against a decrypted dump of the same build.

pair it with [sober-memory-reader](https://github.com/bo-xd/sober-memory-reader)
if you're on the android/linux side instead.

heads up: this is analysis tooling, not a cheat. the injector/spoof parts are
built but never ran against a live session — read the status table before
assuming anything works. and obviously, using executors or patched clients
against roblox is on you and your (alt) account.

## what's inside

**static analysis (runs on linux, no windows needed):**

- `integrity_model.cpp` — the checksum model: hashes all 273,577 function
  spans from `.pdata` (FNV-1a, <1s), then proves a single flipped byte in any
  function flags exactly one span. this is the "why naive patching gets
  caught" demo.
- `impfix_rebuild.cpp` — hyperion moved the import directory into its own
  `.impfix` section with shadow thunks. this walks it and rebuilds a clean
  import manifest (855 imports, 34 shadow→IAT records).
- `loader_dll_map.cpp` — maps the runtime DLL (`RobloxPlayerBeta.dll`,
  internally `loader.dll`): sections, exports (`run`), TLS callback, DllMain,
  imports, code/data survey of the 15.9MB `.byfron` section.
- `vm_locator.cpp` — MSVC RTTI chain walker: type descriptor → COL → vtable.
  found all 7 engine class anchors on the live build (ScriptContext,
  DataModel, LuaSourceContainer, ...). output in `examples/`.
- `rbxoffsets.cpp` — parses/validates community offset dumps against the
  actual image (1002 property offsets / 297 classes checked).
- `offset_scanner.cpp` — AOB scanner with nibble wildcards (`4? B? ...`),
  every hit validated against `.pdata` function bounds. the auto-update core.

**emulation:**

- `byfron_emulator.cpp` — unicorn harness that executes real hyperion code
  headless. survey mode classifies all 1,840 runtime functions (12/60 run
  cold, 48/60 need init state); init mode replays the TLS-callback → DllMain
  chain and names each missing environment piece. the fault chain IS the
  roadmap.
- `poc/emulator_poc.cpp` — the xxHash64-hunting pipeline (the runtime uses
  XXH64 primes; constants located, wrapper entry found via exception dir).

**windows components (cross-compiled, built not run — see status):**

- `spoof_layer.cpp` — clean-environment hook layer (MinHook):
  `IsDebuggerPresent` → 0, debug-port queries forged, own module filtered
  from both module-enumeration views.
- `injector.cpp` — classic LoadLibrary delivery. simplest path, most visible.
- `hwid_spoof.cpp` — machine identity: dump / derive / apply (MachineGuid).
- `poc/injection_poc.cpp` — code-cave proof: 28,338 caves / 4.8MB of
  alignment padding that the integrity spans don't cover; a payload written
  there changes **zero** checksum spans.
- `vm/` — QEMU/KVM windows guest scaffold (unattended install answer file,
  guest-side memory dumper, ISO injector). the VM is where live testing
  happens without touching a daily machine.

## verified findings (short version)

- the shipped exe is packed: `.text` is encrypted on disk (entropy 8.00),
  entry point sits in the `tempest` section (hyperion loader stub), and the
  import directory lives inside `.impfix` — not `.rdata`.
- the runtime is a separate shipped DLL (`RobloxPlayerBeta.dll`, internal
  name `loader.dll`) with one export (`run`) and a real TLS callback —
  that's the earliest init point.
- integrity coverage: every function body is spanned; inter-function padding
  is not. 4.8MB of usable cave space measured.
- the runtime's checksum is xxHash64 (primes found in code); the wrapper is
  an 86KB obfuscated function that cold-calls diverge from — it needs its
  real initialization state (TLS cb → DllMain chain).

full write-up with byte-level proof for all of this is in the works —
the analysis was done alongside [sober-memory-reader](https://github.com/bo-xd/sober-memory-reader).

## build

```bash
# linux analysis tools (needs capstone + unicorn dev libs, or pip wheels)
g++ -std=c++17 -O2 -o integrity_model src/integrity_model.cpp
g++ -std=c++17 -O2 -o vm_locator src/vm_locator.cpp -lcapstone

# windows components (llvm-mingw cross, or MSVC on windows)
x86_64-w64-mingw32-g++ -std=c++17 -O2 -shared -o SpoofLayer.dll \
    src/spoof_layer.cpp -lshlwapi -lpsapi -static-libgcc -static-libstdc++
# (spoof_layer needs MinHook — see header comment)
```

## status

| tool | built | ran |
|---|---|---|
| integrity_model / impfix_rebuild / loader_dll_map / vm_locator / offset_scanner / rbxoffsets | ✅ | ✅ against live-build images |
| byfron_emulator | ✅ | ✅ executes real hyperion code; full init-chain replay open |
| injection_poc / emulator_poc | ✅ | ✅ |
| spoof_layer / injector / hwid_spoof / memdump | ✅ cross-compiled | ❌ needs a windows vm session |

## contributing

the two open problems that would actually move this forward:
1. android packed-relocation (ANDROID_RELA) decoder — unlocks static vtable
   resolution on the engine lib without a live dump
2. the init-chain replay in `byfron_emulator` — each fault names the next
   structure to model (TEB done, currently at a null+0x10 deref)

MIT — see LICENSE.
