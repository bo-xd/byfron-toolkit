# byfron-toolkit

technical notes + tooling for **byfron/hyperion**, the protection stack on
roblox's windows client (`RobloxPlayerBeta.exe`). everything below was
derived from the shipped binaries of build 0.751.x — section offsets, byte
patterns and counts are from that build and will drift as roblox updates.

the repo also contains the tools used to produce every number here, so the
whole pass is repeatable on the next client version.

## the two-binary split

byfron is not one thing — it's a loader exe plus a runtime dll.

**the exe (`RobloxPlayerBeta.exe`, ~150MB shipped)** is packed:

- `.text` is encrypted at rest — entropy 8.00 on disk, 6.81 after the loader
  decrypts it in memory. 110 MB of code.
- the real entry point is hidden: the PE entry sits inside a tiny `tempest`
  section (20 bytes, mostly padding) which is the hyperion loader stub. it
  decrypts `.text`, then hands off to the real MSVC `mainCRTStartup` further
  in.
- the import directory does not live in `.rdata` like a normal link — hyperion
  moves it into its own `.impfix` section, routes imports through shadow
  thunks placed in the `.byfron` section, and keeps a table binding each
  shadow thunk to its real IAT slot in `.rdata` (34 records in 0.751.x, one
  per DLL).
- the only non-system import is `RobloxPlayerBeta.dll!run` — and its thunks
  live inside the `.byfron` section itself.
- other hyperion-owned sections: `CPADinfo` (anti-tamper marker, magic
  `CPad`), `ls` (relocated pointer table), `.xbld` (build provenance), plus a
  3.3 MB unnamed section that stays encrypted even in memory dumps taken
  before the runtime initializes.

**the dll (`RobloxPlayerBeta.dll`, 18 MB, internal name `loader.dll`)** is
the actual protection runtime:

- one giant `.byfron` section (15.9 MB) — plaintext code + data tables
  (unlike the exe, this part is not encrypted).
- one export: `run`. the exe calls it after validation; that's the moment the
  game starts.
- its **TLS callback** (`0x180CCAF30` in 0.751.x) runs before `DllMain` —
  the earliest protection init that exists.
- `DllMain` (`0x180E2F910`) dispatches `DLL_PROCESS_ATTACH` to an
  initialization routine that builds the runtime state.
- mostly-zero-at-rest sections: `.data` is 99% zeros and a `.fptable` is 100%
  zeros in the file — both are populated at runtime by the protection layer
  (resolved API pointers, internal state). anything you want to know about
  what the runtime actually uses lives there after load, not on disk.

## load-time flow

```
exe entry (tempest stub)
  ├─ decrypt .text (entropy 8.00 -> 6.81)
  ├─ rebuild/validate imports (.impfix shadow thunks -> real IAT in .rdata)
  ├─ map + validate RobloxPlayerBeta.dll
  │     ├─ dll TLS callback 0x180CCAF30   <- earliest protection init
  │     ├─ DllMain 0x180E2F910 -> init 0x180372760
  │     └─ runtime state built (the mostly-zero sections fill in)
  ├─ call dll!run                          <- guarded game entry
  ├─ watchdog/integrity threads start
  └─ telemetry (tempest) streams evidence to roblox servers
```

the `run` call has no static cross-reference in the exe — the pointer is
established by the protection layer after dll validation, which is why
naive "find the call to run" passes come up empty.

## the integrity model

- the exe's exception directory declares **273,577** function spans
  (~110 MB). function bodies are checksum-covered; the alignment padding
  **between** functions is not — measured at **4.8 MB across 28,338 caves**
  (largest single cave: 181 KB). that's the placement surface for anything
  that must stay checksum-invisible.
- the runtime's checksum is **xxHash64** — the xxH64 primes
  (`0x9E3779B185EBCA87`, `0xC2B2AE3D27D4EB4F`, ...) appear as immediates
  inside an 86 KB obfuscated wrapper (`0x2BABA0..0x2CFB30` in the dll).
  the wrapper derives internal state from its 4th argument and diverges
  under synthetic inputs — it has to be driven through its real
  initialization chain, not cold-called.
- dll code is deliberately under-covered: the dll's exception directory has
  only **1,840 unwind entries for ~16 MB of code** — most runtime functions
  have no unwind info (SEH-based control flow, no standard prologues).
- compiler hardening is on top: 141,095 CFG entries, XFG present,
  `PROTECT_DELAYLOAD_IAT` + delayload IAT in its own section.

## imports + api resolution

the exe statically imports 36 dlls / 855 functions — but the sensitive ones
are resolved at runtime. the dll imports only 81 functions statically
(including the anti-debug set: `IsDebuggerPresent`,
`SetUnhandledExceptionFilter`, `RaiseException`, `VirtualProtect`; ntdll
only for the `RtlUnwind` family) and carries name-string tables with **no
static cross-references** — the resolver builds its tables at runtime into
the zero-at-rest regions. hooking individual call sites misses these; the
resolver's output tables are the observation point.

## detection + enforcement

the windows side has no static kick table — enforcement is
**telemetry-first**: checks stream evidence via the tempest pipeline and the
backend decides (kicks, deferred bans days later). the android client is the
window into the taxonomy, because it ships the kick-reason enum in the clear.
its registration table (recovered by restart-disassembly of
`0x1E09F00..0x1E0B400` in `libroblox.so`, registrar at `+0x1B0EB7A`):

```
0x12F AndroidAnticheatKick      0x130 AndroidEmulatorKick
0x131 AndroidRootedKick         0x132 ScreentimeLockoutKick
0x12A NetworkMisbehavior        0x12B NetworkSecurity
0x13C DisconnectRemoteAttestationUnsupported
0x13D DisconnectRemoteAttestationGeneralFailure
0x13E DisconnectRemoteAttestationTimeout
0x13F DisconnectRemoteAttestationOSOutOfDate
0x140 DisconnectRemoteAttestationBootValidationFailure
0x200+ Placelaunch* (server-side placelaunch outcomes)
```

notes from that table: android kicks are **local and immediate** (fast
feedback, unlike windows deferred bans), emulator and root state have
dedicated kick ids, remote attestation covers boot/OS state, and the config
is fetched per-session (`AntiCheatConfiguration`) so detection rules change
without a client update.

## numbers at a glance

| what | value |
|---|---|
| exe integrity spans | 273,577 (`.pdata`) |
| checksum | xxHash64, obfuscated wrapper (85,904 bytes) |
| unhashed cave space in `.text` | 4.8 MB / 28,338 caves |
| runtime dll | 18.4 MB, `.byfron` 15.9 MB plaintext |
| runtime functions without unwind info | most of ~16 MB (1,840 covered) |
| CFG entries / XFG | 141,095 / present |
| runtime static imports | 81 (anti-debug set included) |
| shadow-thunk → IAT records | 34 |

## tooling

each number above is reproducible with a tool in this repo:
`integrity_model` (spans + tamper demo), `impfix_rebuild` (import
normalization), `loader_dll_map` (runtime mapper), `vm_locator` (RTTI
vtable anchors), `rbxoffsets` (offset-dump validation), `offset_scanner`
(AOB with nibble wildcards), `byfron_emulator` (headless execution of
runtime code + init-chain replay), `poc/injection_poc` (cave measurement),
`poc/emulator_poc` (xxhash pipeline). build flags are in each source
header; the windows components cross-compile with llvm-mingw or MSVC
(`spoof_layer` needs MinHook).

## examples

runnable code, not data dumps:

```
examples/rtti_chain_walk.cpp     minimal MSVC RTTI chain walk (any PE, any class)
examples/integrity_span_check.cpp  the checksum model in ~60 lines, with tamper demo
```

```bash
g++ -O2 -o rtti_chain_walk examples/rtti_chain_walk.cpp
./rtti_chain_walk RobloxPlayerBeta.exe ScriptContext   # -> vftable rvas
./integrity_span_check RobloxPlayerBeta.exe --tamper   # -> 1 byte -> 1 span
```

per-build drift is real: section layouts already shifted between the two
builds compared while writing this. re-run the tools on each new client
before trusting any offset.

## license

MIT — see LICENSE.
