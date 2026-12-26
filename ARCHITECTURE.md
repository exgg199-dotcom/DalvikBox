# DalvikBox Architecture

DalvikBox is intentionally split into two clean layers with **zero external dependencies**:

```text
┌──────────────────────────────────────────────────────────┐
│                 App/DalvikBoxApp (iOS)                   │
│   SwiftUI UI · File Importer · AndroidNodeView · Logcat  │
└───────────────────────────┬──────────────────────────────┘
                            │ imports
┌───────────────────────────▼──────────────────────────────┐
│                Sources/DalvikCore (SwiftPM)              │
│  ┌────────────┐  ┌────────────┐  ┌────────────────────┐  │
│  │ APKArchive │─▶│ AXML/ARSC  │─▶│ DEXFile / Disasm   │  │
│  │ ZIP+DEFLATE│  │  Manifest  │  │ Bytecode Loader    │  │
│  └────────────┘  └────────────┘  └─────────┬──────────┘  │
│                                            ▼             │
│  ┌────────────────────────────────────────────────────┐  │
│  │ DalvikVM (Pure-Swift Register Interpreter, No JIT) │  │
│  └────────────────────────┬───────────────────────────┘  │
│                           ▼                              │
│  ┌────────────────────────────────────────────────────┐  │
│  │ AndroidRuntimeBridge (java.* + android.* View Tree)│  │
│  └────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────┘
```

## Clean-Room Design Principles

1. **No Copied Code:** All binary parsers (ZIP, RFC 1951 DEFLATE, CRC-32, AXML, ARSC, DEX) and the register-based Dalvik VM are authored from scratch from public format specifications.
2. **No JIT Required:** Apple's iOS W^X policy blocks dynamic code generation (`MAP_JIT`) for standard sideloaded apps. Executing Dalvik bytecode directly in a Swift interpreter loop ensures DalvikBox runs on stock iPhones without jailbreak or AltJIT.
3. **Instruction Budget Safety:** Each VM invocation enforces a configurable `maxInstructionsPerInvocation` limit so faulty or infinite-looping APKs cannot freeze the host iOS app.
4. **Honest Compatibility Diagnostics:** Native `.so` libraries and unimplemented framework API calls are surfaced immediately in both the UI compatibility banner and the live Logcat console.
