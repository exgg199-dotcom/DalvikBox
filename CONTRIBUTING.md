# Contributing to DalvikBox

Contributions are welcome! Because DalvikBox is a **clean-room** open-source project under the MIT License, please follow these rules when contributing:

1. **Clean-Room Only:** Do not copy code from AOSP, third-party emulators, or GPL/proprietary projects. Implement features from public specifications and original code.
2. **Zero External Dependencies:** Keep `DalvikCore` dependency-free using only Swift Standard Library and system frameworks (`Foundation`, `Compression`).
3. **Add Unit Tests:** Every new Dalvik opcode, parser enhancement, or Android framework class should include tests in `Tests/DalvikCoreTests/`.

## Good First Contributions

- Additional Android widgets (`CheckBox`, `Switch`, `ImageView`, `ProgressBar`, `FrameLayout`, `RelativeLayout`)
- XML layout inflation (`setContentView(int layoutResID)`) from `res/layout/*.xml` using `AXMLParser`
- Additional Dalvik opcodes (`packed-switch`, `sparse-switch`, `fill-array-data`, `try/catch` exception tables)
- `java.lang.String` and `java.util.*` standard library coverage
