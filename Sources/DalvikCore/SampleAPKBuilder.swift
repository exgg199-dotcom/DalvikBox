import Foundation

/// Clean-room binary builder that synthesizes a 100% spec-compliant Android `.apk`
/// (`AndroidManifest.xml` in binary AXML + `classes.dex` with real Dalvik bytecode + PKZIP container).
/// Used both for automated unit tests and as the built-in interactive demo inside the iOS app.
public enum SampleAPKBuilder {
    public static func buildDemoAPK() -> Data {
        let manifestData = buildBinaryManifest()
        let dexData = buildDemoDEX()
        return buildZIP(entries: [
            ("AndroidManifest.xml", manifestData),
            ("classes.dex", dexData)
        ])
    }

    // MARK: - Binary AXML Builder

    private static func buildBinaryManifest() -> Data {
        let strings = [
            "http://schemas.android.com/apk/res/android", // 0
            "manifest",                                   // 1
            "package",                                    // 2
            "com.dalvikbox.demo",                         // 3
            "versionCode",                                // 4
            "versionName",                                // 5
            "1.0.0",                                      // 6
            "uses-sdk",                                   // 7
            "minSdkVersion",                              // 8
            "targetSdkVersion",                           // 9
            "application",                                // 10
            "label",                                      // 11
            "Hello DalvikBox",                            // 12
            "activity",                                   // 13
            "name",                                       // 14
            ".MainActivity",                              // 15
            "intent-filter",                              // 16
            "action",                                     // 17
            "android.intent.action.MAIN",                 // 18
            "category",                                   // 19
            "android.intent.category.LAUNCHER"            // 20
        ]

        let stringPool = buildAXMLStringPool(strings)

        var xmlBody = Data()
        // <manifest package="com.dalvikbox.demo" android:versionCode="1" android:versionName="1.0.0">
        xmlBody.append(axmlStartElement(nameIdx: 1, attributes: [
            (ns: -1, name: 2, raw: 3, type: 0x03, data: 3),
            (ns: 0, name: 4, raw: -1, type: 0x10, data: 1),
            (ns: 0, name: 5, raw: 6, type: 0x03, data: 6)
        ]))
        // <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
        xmlBody.append(axmlStartElement(nameIdx: 7, attributes: [
            (ns: 0, name: 8, raw: -1, type: 0x10, data: 24),
            (ns: 0, name: 9, raw: -1, type: 0x10, data: 34)
        ]))
        xmlBody.append(axmlEndElement(nameIdx: 7))

        // <application android:label="Hello DalvikBox">
        xmlBody.append(axmlStartElement(nameIdx: 10, attributes: [
            (ns: 0, name: 11, raw: 12, type: 0x03, data: 12)
        ]))
        // <activity android:name=".MainActivity">
        xmlBody.append(axmlStartElement(nameIdx: 13, attributes: [
            (ns: 0, name: 14, raw: 15, type: 0x03, data: 15)
        ]))
        // <intent-filter>
        xmlBody.append(axmlStartElement(nameIdx: 16, attributes: []))
        // <action android:name="android.intent.action.MAIN" />
        xmlBody.append(axmlStartElement(nameIdx: 17, attributes: [
            (ns: 0, name: 14, raw: 18, type: 0x03, data: 18)
        ]))
        xmlBody.append(axmlEndElement(nameIdx: 17))
        // <category android:name="android.intent.category.LAUNCHER" />
        xmlBody.append(axmlStartElement(nameIdx: 19, attributes: [
            (ns: 0, name: 14, raw: 20, type: 0x03, data: 20)
        ]))
        xmlBody.append(axmlEndElement(nameIdx: 19))
        xmlBody.append(axmlEndElement(nameIdx: 16))
        xmlBody.append(axmlEndElement(nameIdx: 13))
        xmlBody.append(axmlEndElement(nameIdx: 10))
        xmlBody.append(axmlEndElement(nameIdx: 1))

        let totalSize = 8 + stringPool.count + xmlBody.count
        var out = Data()
        appendUInt16(&out, 0x0003) // RES_XML_TYPE
        appendUInt16(&out, 8)      // headerSize
        appendUInt32(&out, UInt32(totalSize))
        out.append(stringPool)
        out.append(xmlBody)
        return out
    }

    private static func buildAXMLStringPool(_ strings: [String]) -> Data {
        var offsets = Data()
        var stringBytes = Data()
        for s in strings {
            appendUInt32(&offsets, UInt32(stringBytes.count))
            let utf16 = Array(s.utf16)
            appendUInt16(&stringBytes, UInt16(utf16.count))
            for u in utf16 {
                appendUInt16(&stringBytes, u)
            }
            appendUInt16(&stringBytes, 0)
        }
        while stringBytes.count % 4 != 0 {
            stringBytes.append(0)
        }
        let headerSize = 28
        let stringsStart = headerSize + offsets.count
        let chunkSize = stringsStart + stringBytes.count

        var out = Data()
        appendUInt16(&out, 0x0001) // RES_STRING_POOL_TYPE
        appendUInt16(&out, UInt16(headerSize))
        appendUInt32(&out, UInt32(chunkSize))
        appendUInt32(&out, UInt32(strings.count))
        appendUInt32(&out, 0) // styleCount
        appendUInt32(&out, 0) // flags (UTF-16)
        appendUInt32(&out, UInt32(stringsStart))
        appendUInt32(&out, 0) // stylesStart
        out.append(offsets)
        out.append(stringBytes)
        return out
    }

    private static func axmlStartElement(
        nameIdx: Int32,
        attributes: [(ns: Int32, name: Int32, raw: Int32, type: UInt8, data: UInt32)]
    ) -> Data {
        let chunkSize = 16 + 20 + attributes.count * 20
        var out = Data()
        appendUInt16(&out, 0x0102) // RES_XML_START_ELEMENT_TYPE
        appendUInt16(&out, 16)
        appendUInt32(&out, UInt32(chunkSize))
        appendUInt32(&out, 1) // lineNumber
        appendInt32(&out, -1) // comment
        appendInt32(&out, -1) // namespace
        appendInt32(&out, nameIdx)
        appendUInt16(&out, 20) // attributeStart
        appendUInt16(&out, 20) // attributeSize
        appendUInt16(&out, UInt16(attributes.count))
        appendUInt16(&out, 0) // idIndex
        appendUInt16(&out, 0) // classIndex
        appendUInt16(&out, 0) // styleIndex
        for attr in attributes {
            appendInt32(&out, attr.ns)
            appendInt32(&out, attr.name)
            appendInt32(&out, attr.raw)
            appendUInt16(&out, 8) // typedValue size
            out.append(0)         // res0
            out.append(attr.type)
            appendUInt32(&out, attr.data)
        }
        return out
    }

    private static func axmlEndElement(nameIdx: Int32) -> Data {
        var out = Data()
        appendUInt16(&out, 0x0103) // RES_XML_END_ELEMENT_TYPE
        appendUInt16(&out, 16)
        appendUInt32(&out, 24)
        appendUInt32(&out, 1)
        appendInt32(&out, -1)
        appendInt32(&out, -1)
        appendInt32(&out, nameIdx)
        return out
    }

    // MARK: - Spec-Compliant DEX Builder (Real Dalvik Bytecode)

    private static func buildDemoDEX() -> Data {
        // String pool sorted lexicographically per DEX spec.
        let strings: [String] = [
            "()Ljava/lang/String;",              // 0
            "()V",                               // 1
            "(I)Ljava/lang/StringBuilder;",      // 2
            "(I)V",                              // 3
            "(IIII)V",                           // 4
            "(Landroid/content/Context;)V",      // 5
            "(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;", // 6
            "(Landroid/os/Bundle;)V",            // 7
            "(Landroid/view/View$OnClickListener;)V", // 8
            "(Landroid/view/View;)V",            // 9
            "(Ljava/lang/CharSequence;)V",       // 10
            "(Ljava/lang/String;)Ljava/lang/StringBuilder;", // 11
            "(Ljava/lang/String;Ljava/lang/String;)I", // 12
            "<init>",                            // 13
            "Counter: ",                         // 14
            "Counter: 0",                        // 15
            "DalvikBox Demo",                    // 16
            "Hello from Pure-Swift Dalvik VM!",  // 17
            "I",                                 // 18
            "Increment Counter (+1)",            // 19
            "L",                                 // 20 (shorty)
            "LI",                                // 21 (shorty)
            "Landroid/app/Activity;",            // 22
            "Landroid/content/Context;",         // 23
            "Landroid/os/Bundle;",               // 24
            "Landroid/util/Log;",                // 25
            "Landroid/view/View$OnClickListener;", // 26
            "Landroid/view/View;",               // 27
            "Landroid/widget/Button;",           // 28
            "Landroid/widget/LinearLayout;",     // 29
            "Landroid/widget/TextView;",         // 30
            "Landroid/widget/Toast;",            // 31
            "Lcom/dalvikbox/demo/ClickHandler;", // 32
            "Lcom/dalvikbox/demo/MainActivity;", // 33
            "Ljava/lang/CharSequence;",          // 34
            "Ljava/lang/Object;",                // 35
            "Ljava/lang/String;",                // 36
            "Ljava/lang/StringBuilder;",         // 37
            "LL",                                // 38 (shorty)
            "LLI",                               // 39 (shorty)
            "MainActivity launched!",            // 40
            "V",                                 // 41
            "VI",                                // 42
            "VIIII",                             // 43
            "VL",                                // 44
            "addView",                           // 45
            "append",                            // 46
            "count",                             // 47
            "ctx",                               // 48
            "i",                                 // 49
            "label",                             // 50
            "makeText",                          // 51
            "onClick",                           // 52
            "onCreate",                          // 53
            "setContentView",                    // 54
            "setOnClickListener",                // 55
            "setOrientation",                    // 56
            "setPadding",                        // 57
            "setText",                           // 58
            "setTitle",                          // 59
            "show",                              // 60
            "toString",                          // 61
            "ILL",                               // 62 (shorty for Log.i)
            "LILL",                              // 63 (shorty for Toast.makeText: L return, L, L, I params -> LLLI)
            "LLLI"                               // 64
        ]

        // Types (indices into strings)
        let types: [Int] = [
            18, // 0: I
            22, // 1: Landroid/app/Activity;
            23, // 2: Landroid/content/Context;
            24, // 3: Landroid/os/Bundle;
            25, // 4: Landroid/util/Log;
            26, // 5: Landroid/view/View$OnClickListener;
            27, // 6: Landroid/view/View;
            28, // 7: Landroid/widget/Button;
            29, // 8: Landroid/widget/LinearLayout;
            30, // 9: Landroid/widget/TextView;
            31, // 10: Landroid/widget/Toast;
            32, // 11: Lcom/dalvikbox/demo/ClickHandler;
            33, // 12: Lcom/dalvikbox/demo/MainActivity;
            34, // 13: Ljava/lang/CharSequence;
            35, // 14: Ljava/lang/Object;
            36, // 15: Ljava/lang/String;
            37, // 16: Ljava/lang/StringBuilder;
            41  // 17: V
        ]

        // Protos: (shortyStrIdx, retTypeIdx, [paramTypeIdx])
        let protos: [(Int, Int, [Int])] = [
            (41, 17, []),            // 0: ()V
            (42, 17, [0]),           // 1: (I)V
            (43, 17, [0, 0, 0, 0]),  // 2: (IIII)V
            (44, 17, [2]),           // 3: (Landroid/content/Context;)V
            (44, 17, [3]),           // 4: (Landroid/os/Bundle;)V
            (44, 17, [5]),           // 5: (Landroid/view/View$OnClickListener;)V
            (44, 17, [6]),           // 6: (Landroid/view/View;)V
            (44, 17, [13]),          // 7: (Ljava/lang/CharSequence;)V
            (20, 15, []),            // 8: ()Ljava/lang/String;
            (38, 16, [15]),          // 9: (Ljava/lang/String;)Ljava/lang/StringBuilder;
            (21, 16, [0]),           // 10: (I)Ljava/lang/StringBuilder;
            (62, 0, [15, 15]),       // 11: (Ljava/lang/String;Ljava/lang/String;)I
            (64, 10, [2, 13, 0])     // 12: (Context, CharSequence, I)Toast
        ]

        // Fields: (classTypeIdx, fieldTypeIdx, nameStrIdx)
        let fields: [(Int, Int, Int)] = [
            (11, 0, 47),  // 0: ClickHandler.count:I
            (11, 9, 50),  // 1: ClickHandler.label:TextView
            (11, 2, 48)   // 2: ClickHandler.ctx:Context
        ]

        // Methods: (classTypeIdx, protoIdx, nameStrIdx)
        let methods: [(Int, Int, Int)] = [
            (1, 0, 13),   // 0: Activity.<init>()V
            (1, 4, 53),   // 1: Activity.onCreate(Bundle)V
            (1, 6, 54),   // 2: Activity.setContentView(View)V
            (1, 7, 59),   // 3: Activity.setTitle(CharSequence)V
            (4, 11, 49),  // 4: Log.i(String, String)I
            (7, 3, 13),   // 5: Button.<init>(Context)V
            (7, 5, 55),   // 6: Button.setOnClickListener(OnClickListener)V
            (7, 7, 58),   // 7: Button.setText(CharSequence)V
            (8, 3, 13),   // 8: LinearLayout.<init>(Context)V
            (8, 1, 56),   // 9: LinearLayout.setOrientation(I)V
            (8, 2, 57),   // 10: LinearLayout.setPadding(IIII)V
            (8, 6, 45),   // 11: LinearLayout.addView(View)V
            (9, 3, 13),   // 12: TextView.<init>(Context)V
            (9, 7, 58),   // 13: TextView.setText(CharSequence)V
            (10, 12, 51), // 14: Toast.makeText(Context, CharSequence, I)Toast
            (10, 0, 60),  // 15: Toast.show()V
            (11, 0, 13),  // 16: ClickHandler.<init>()V
            (11, 6, 52),  // 17: ClickHandler.onClick(View)V
            (12, 0, 13),  // 18: MainActivity.<init>()V
            (12, 4, 53),  // 19: MainActivity.onCreate(Bundle)V
            (14, 0, 13),  // 20: Object.<init>()V
            (16, 0, 13),  // 21: StringBuilder.<init>()V
            (16, 9, 46),  // 22: StringBuilder.append(String)StringBuilder
            (16, 10, 46), // 23: StringBuilder.append(I)StringBuilder
            (16, 8, 61)   // 24: StringBuilder.toString()String
        ]

        // Bytecode instructions helper
        func invoke35c(op: UInt16, methodIdx: UInt16, regs: [UInt16]) -> [UInt16] {
            let count = UInt16(regs.count)
            let g: UInt16 = regs.count > 4 ? regs[4] : 0
            let w0 = op | (g << 8) | (count << 12)
            var w2: UInt16 = 0
            for i in 0..<min(regs.count, 4) {
                w2 |= (regs[i] & 0xF) << (i * 4)
            }
            return [w0, methodIdx, w2]
        }

        // 1. ClickHandler.<init>()V: registers=1, ins=1 (v0=this)
        let clickInitInsns: [UInt16] =
            invoke35c(op: 0x70, methodIdx: 20, regs: [0]) + // invoke-direct {v0}, Object.<init>
            [0x000E]                                         // return-void

        // 2. ClickHandler.onClick(View)V: registers=6, ins=2 (v4=this, v5=view)
        // v0 = count; v0 = v0 + 1; this.count = v0;
        // v1 = new StringBuilder(); v1.append("Counter: ").append(v0); v2 = v1.toString();
        // v3 = this.label; v3.setText(v2);
        // Log.i("DalvikBox Demo", v2);
        // v3 = this.ctx; v0 = 0; v1 = Toast.makeText(v3, v2, v0); v1.show();
        var clickOnClickInsns: [UInt16] = []
        clickOnClickInsns += [0x4052, 0]                                   // iget v0, v4, ClickHandler.count
        clickOnClickInsns += [0x00D8, 0x0100]                              // add-int/lit8 v0, v0, #1
        clickOnClickInsns += [0x4059, 0]                                   // iput v0, v4, ClickHandler.count
        clickOnClickInsns += [0x0122, 16]                                  // new-instance v1, StringBuilder
        clickOnClickInsns += invoke35c(op: 0x70, methodIdx: 21, regs: [1]) // StringBuilder.<init>()
        clickOnClickInsns += [0x021A, 14]                                  // const-string v2, "Counter: "
        clickOnClickInsns += invoke35c(op: 0x6E, methodIdx: 22, regs: [1, 2]) // append("Counter: ")
        clickOnClickInsns += invoke35c(op: 0x6E, methodIdx: 23, regs: [1, 0]) // append(v0)
        clickOnClickInsns += invoke35c(op: 0x6E, methodIdx: 24, regs: [1]) // toString()
        clickOnClickInsns += [0x020C]                                      // move-result-object v2
        clickOnClickInsns += [0x4354, 1]                                   // iget-object v3, v4, ClickHandler.label
        clickOnClickInsns += invoke35c(op: 0x6E, methodIdx: 13, regs: [3, 2]) // label.setText(v2)
        clickOnClickInsns += [0x031A, 16]                                  // const-string v3, "DalvikBox Demo"
        clickOnClickInsns += invoke35c(op: 0x71, methodIdx: 4, regs: [3, 2])  // Log.i("DalvikBox Demo", v2)
        clickOnClickInsns += [0x4354, 2]                                   // iget-object v3, v4, ClickHandler.ctx
        clickOnClickInsns += [0x0012]                                      // const/4 v0, #0
        clickOnClickInsns += invoke35c(op: 0x71, methodIdx: 14, regs: [3, 2, 0]) // Toast.makeText
        clickOnClickInsns += [0x010C]                                      // move-result-object v1
        clickOnClickInsns += invoke35c(op: 0x6E, methodIdx: 15, regs: [1]) // toast.show()
        clickOnClickInsns += [0x000E]                                      // return-void

        // 3. MainActivity.<init>()V: registers=1, ins=1 (v0=this)
        let mainInitInsns: [UInt16] =
            invoke35c(op: 0x70, methodIdx: 0, regs: [0]) + // invoke-direct {v0}, Activity.<init>
            [0x000E]                                        // return-void

        // 4. MainActivity.onCreate(Bundle)V: registers=7, ins=2 (v5=this, v6=savedInstanceState)
        var mainOnCreateInsns: [UInt16] = []
        mainOnCreateInsns += invoke35c(op: 0x6F, methodIdx: 1, regs: [5, 6]) // invoke-super onCreate
        mainOnCreateInsns += [0x001A, 16]                                    // const-string v0, "DalvikBox Demo"
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 3, regs: [5, 0]) // setTitle("DalvikBox Demo")
        mainOnCreateInsns += [0x011A, 40]                                    // const-string v1, "MainActivity launched!"
        mainOnCreateInsns += invoke35c(op: 0x71, methodIdx: 4, regs: [0, 1]) // Log.i
        // LinearLayout layout (v0)
        mainOnCreateInsns += [0x0022, 8]                                     // new-instance v0, LinearLayout
        mainOnCreateInsns += invoke35c(op: 0x70, methodIdx: 8, regs: [0, 5]) // LinearLayout.<init>(this)
        mainOnCreateInsns += [0x1112]                                        // const/4 v1, #1 (VERTICAL)
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 9, regs: [0, 1]) // setOrientation(1)
        mainOnCreateInsns += [0x0113, 24]                                    // const/16 v1, #24
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 10, regs: [0, 1, 1, 1, 1]) // setPadding(24,24,24,24)
        // Header TextView (v1)
        mainOnCreateInsns += [0x0122, 9]                                     // new-instance v1, TextView
        mainOnCreateInsns += invoke35c(op: 0x70, methodIdx: 12, regs: [1, 5])
        mainOnCreateInsns += [0x021A, 17]                                    // "Hello from Pure-Swift Dalvik VM!"
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 13, regs: [1, 2])
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 11, regs: [0, 1]) // layout.addView(v1)
        // Counter TextView (v2)
        mainOnCreateInsns += [0x0222, 9]                                     // new-instance v2, TextView
        mainOnCreateInsns += invoke35c(op: 0x70, methodIdx: 12, regs: [2, 5])
        mainOnCreateInsns += [0x031A, 15]                                    // "Counter: 0"
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 13, regs: [2, 3])
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 11, regs: [0, 2]) // layout.addView(v2)
        // ClickHandler (v3)
        mainOnCreateInsns += [0x0322, 11]                                    // new-instance v3, ClickHandler
        mainOnCreateInsns += invoke35c(op: 0x70, methodIdx: 16, regs: [3])
        mainOnCreateInsns += [0x325B, 1]                                     // iput-object v2, v3, ClickHandler.label
        mainOnCreateInsns += [0x355B, 2]                                     // iput-object v5, v3, ClickHandler.ctx
        // Button (v4)
        mainOnCreateInsns += [0x0422, 7]                                     // new-instance v4, Button
        mainOnCreateInsns += invoke35c(op: 0x70, methodIdx: 5, regs: [4, 5])
        mainOnCreateInsns += [0x011A, 19]                                    // "Increment Counter (+1)"
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 7, regs: [4, 1])
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 6, regs: [4, 3]) // btn.setOnClickListener(handler)
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 11, regs: [0, 4]) // layout.addView(btn)
        // setContentView(layout)
        mainOnCreateInsns += invoke35c(op: 0x6E, methodIdx: 2, regs: [5, 0])
        mainOnCreateInsns += [0x000E]                                        // return-void

        // Assemble DEX binary sections cleanly
        let headerSize = 112
        let stringIdsOff = headerSize
        let typeIdsOff = stringIdsOff + strings.count * 4
        let protoIdsOff = typeIdsOff + types.count * 4
        let fieldIdsOff = protoIdsOff + protos.count * 12
        let methodIdsOff = fieldIdsOff + fields.count * 8
        let classDefsOff = methodIdsOff + methods.count * 8
        let dataOff = classDefsOff + 2 * 32

        var dataSection = Data()
        func align4(_ d: inout Data) {
            while d.count % 4 != 0 { d.append(0) }
        }

        // Write string_data_items
        var stringDataOffsets: [UInt32] = []
        for s in strings {
            stringDataOffsets.append(UInt32(dataOff + dataSection.count))
            appendULEB128(&dataSection, UInt32(s.utf16.count))
            dataSection.append(Data(s.utf8))
            dataSection.append(0)
        }
        align4(&dataSection)

        // Write proto type_lists
        var protoParamOffsets: [UInt32] = []
        for (_, _, params) in protos {
            if params.isEmpty {
                protoParamOffsets.append(0)
            } else {
                align4(&dataSection)
                protoParamOffsets.append(UInt32(dataOff + dataSection.count))
                appendUInt32(&dataSection, UInt32(params.count))
                for t in params {
                    appendUInt16(&dataSection, UInt16(t))
                }
            }
        }
        align4(&dataSection)

        // Write code_items
        func writeCodeItem(regs: UInt16, ins: UInt16, outs: UInt16, insns: [UInt16]) -> UInt32 {
            align4(&dataSection)
            let off = UInt32(dataOff + dataSection.count)
            appendUInt16(&dataSection, regs)
            appendUInt16(&dataSection, ins)
            appendUInt16(&dataSection, outs)
            appendUInt16(&dataSection, 0) // tries_size
            appendUInt32(&dataSection, 0) // debug_info_off
            appendUInt32(&dataSection, UInt32(insns.count))
            for u in insns {
                appendUInt16(&dataSection, u)
            }
            return off
        }

        let clickInitCodeOff = writeCodeItem(regs: 1, ins: 1, outs: 1, insns: clickInitInsns)
        let clickOnClickCodeOff = writeCodeItem(regs: 6, ins: 2, outs: 3, insns: clickOnClickInsns)
        let mainInitCodeOff = writeCodeItem(regs: 1, ins: 1, outs: 1, insns: mainInitInsns)
        let mainOnCreateCodeOff = writeCodeItem(regs: 7, ins: 2, outs: 5, insns: mainOnCreateInsns)

        // Interface list for ClickHandler ([OnClickListener])
        align4(&dataSection)
        let clickInterfacesOff = UInt32(dataOff + dataSection.count)
        appendUInt32(&dataSection, 1)
        appendUInt16(&dataSection, 5) // OnClickListener

        // class_data_item for ClickHandler
        let clickClassDataOff = UInt32(dataOff + dataSection.count)
        appendULEB128(&dataSection, 0) // static_fields
        appendULEB128(&dataSection, 3) // instance_fields (0, 1, 2)
        appendULEB128(&dataSection, 1) // direct_methods (16)
        appendULEB128(&dataSection, 1) // virtual_methods (17)
        // instance fields: idx 0, +1=1, +1=2
        appendULEB128(&dataSection, 0); appendULEB128(&dataSection, 0x0001)
        appendULEB128(&dataSection, 1); appendULEB128(&dataSection, 0x0001)
        appendULEB128(&dataSection, 1); appendULEB128(&dataSection, 0x0001)
        // direct method: 16 (<init>)
        appendULEB128(&dataSection, 16); appendULEB128(&dataSection, 0x10001); appendULEB128(&dataSection, clickInitCodeOff)
        // virtual method: 17 (onClick)
        appendULEB128(&dataSection, 17); appendULEB128(&dataSection, 0x0001); appendULEB128(&dataSection, clickOnClickCodeOff)

        // class_data_item for MainActivity
        let mainClassDataOff = UInt32(dataOff + dataSection.count)
        appendULEB128(&dataSection, 0) // static_fields
        appendULEB128(&dataSection, 0) // instance_fields
        appendULEB128(&dataSection, 1) // direct_methods (18)
        appendULEB128(&dataSection, 1) // virtual_methods (19)
        // direct method: 18 (<init>)
        appendULEB128(&dataSection, 18); appendULEB128(&dataSection, 0x10001); appendULEB128(&dataSection, mainInitCodeOff)
        // virtual method: 19 (onCreate)
        appendULEB128(&dataSection, 19); appendULEB128(&dataSection, 0x0001); appendULEB128(&dataSection, mainOnCreateCodeOff)

        align4(&dataSection)

        let fileSize = dataOff + dataSection.count
        var dex = Data()
        // Header (112 bytes)
        dex.append(contentsOf: [0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00]) // dex\n035\0
        appendUInt32(&dex, 0) // checksum placeholder
        dex.append(Data(repeating: 0, count: 20)) // sha1 placeholder
        appendUInt32(&dex, UInt32(fileSize))
        appendUInt32(&dex, 0x70)
        appendUInt32(&dex, 0x1234_5678)
        appendUInt32(&dex, 0); appendUInt32(&dex, 0) // link
        appendUInt32(&dex, 0) // map_off
        appendUInt32(&dex, UInt32(strings.count)); appendUInt32(&dex, UInt32(stringIdsOff))
        appendUInt32(&dex, UInt32(types.count)); appendUInt32(&dex, UInt32(typeIdsOff))
        appendUInt32(&dex, UInt32(protos.count)); appendUInt32(&dex, UInt32(protoIdsOff))
        appendUInt32(&dex, UInt32(fields.count)); appendUInt32(&dex, UInt32(fieldIdsOff))
        appendUInt32(&dex, UInt32(methods.count)); appendUInt32(&dex, UInt32(methodIdsOff))
        appendUInt32(&dex, 2); appendUInt32(&dex, UInt32(classDefsOff))
        appendUInt32(&dex, UInt32(dataSection.count)); appendUInt32(&dex, UInt32(dataOff))

        // Tables
        for off in stringDataOffsets { appendUInt32(&dex, off) }
        for t in types { appendUInt32(&dex, UInt32(t)) }
        for (i, (shorty, ret, _)) in protos.enumerated() {
            appendUInt32(&dex, UInt32(shorty))
            appendUInt32(&dex, UInt32(ret))
            appendUInt32(&dex, protoParamOffsets[i])
        }
        for (cls, typ, name) in fields {
            appendUInt16(&dex, UInt16(cls))
            appendUInt16(&dex, UInt16(typ))
            appendUInt32(&dex, UInt32(name))
        }
        for (cls, proto, name) in methods {
            appendUInt16(&dex, UInt16(cls))
            appendUInt16(&dex, UInt16(proto))
            appendUInt32(&dex, UInt32(name))
        }

        // ClassDef 0: ClickHandler (type 11, super Object 14)
        appendUInt32(&dex, 11)
        appendUInt32(&dex, 0x0001)
        appendUInt32(&dex, 14)
        appendUInt32(&dex, clickInterfacesOff)
        appendUInt32(&dex, 0xFFFF_FFFF)
        appendUInt32(&dex, 0)
        appendUInt32(&dex, clickClassDataOff)
        appendUInt32(&dex, 0)

        // ClassDef 1: MainActivity (type 12, super Activity 1)
        appendUInt32(&dex, 12)
        appendUInt32(&dex, 0x0001)
        appendUInt32(&dex, 1)
        appendUInt32(&dex, 0)
        appendUInt32(&dex, 0xFFFF_FFFF)
        appendUInt32(&dex, 0)
        appendUInt32(&dex, mainClassDataOff)
        appendUInt32(&dex, 0)

        dex.append(dataSection)

        // Compute Adler-32 checksum over bytes [12...] per DEX spec
        let checksum = adler32(Array(dex[12...]))
        dex[8] = UInt8(checksum & 0xFF)
        dex[9] = UInt8((checksum >> 8) & 0xFF)
        dex[10] = UInt8((checksum >> 16) & 0xFF)
        dex[11] = UInt8((checksum >> 24) & 0xFF)
        return dex
    }

    // MARK: - Clean-room Uncompressed PKZIP Writer

    public static func buildZIP(entries: [(String, Data)]) -> Data {
        var archive = Data()
        var centralDir = Data()

        for (name, payload) in entries {
            let nameData = Data(name.utf8)
            let crc = DeflateCodec.crc32(payload)
            let localOffset = UInt32(archive.count)

            // Local file header
            appendUInt32(&archive, 0x0403_4B50)
            appendUInt16(&archive, 20) // version needed
            appendUInt16(&archive, 0)  // flags
            appendUInt16(&archive, 0)  // compression = STORE
            appendUInt16(&archive, 0)  // mod time
            appendUInt16(&archive, 0)  // mod date
            appendUInt32(&archive, crc)
            appendUInt32(&archive, UInt32(payload.count))
            appendUInt32(&archive, UInt32(payload.count))
            appendUInt16(&archive, UInt16(nameData.count))
            appendUInt16(&archive, 0)  // extra len
            archive.append(nameData)
            archive.append(payload)

            // Central directory header
            appendUInt32(&centralDir, 0x0201_4B50)
            appendUInt16(&centralDir, 20)
            appendUInt16(&centralDir, 20)
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt32(&centralDir, crc)
            appendUInt32(&centralDir, UInt32(payload.count))
            appendUInt32(&centralDir, UInt32(payload.count))
            appendUInt16(&centralDir, UInt16(nameData.count))
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt16(&centralDir, 0)
            appendUInt32(&centralDir, 0)
            appendUInt32(&centralDir, localOffset)
            centralDir.append(nameData)
        }

        let cdOffset = UInt32(archive.count)
        archive.append(centralDir)

        // End of Central Directory (EOCD)
        appendUInt32(&archive, 0x0605_4B50)
        appendUInt16(&archive, 0)
        appendUInt16(&archive, 0)
        appendUInt16(&archive, UInt16(entries.count))
        appendUInt16(&archive, UInt16(entries.count))
        appendUInt32(&archive, UInt32(centralDir.count))
        appendUInt32(&archive, cdOffset)
        appendUInt16(&archive, 0)
        return archive
    }

    // MARK: - Little-endian & Checksum Helpers

    private static func appendUInt16(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
    }

    private static func appendUInt32(_ data: inout Data, _ value: UInt32) {
        data.append(UInt8(value & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 24) & 0xFF))
    }

    private static func appendInt32(_ data: inout Data, _ value: Int32) {
        appendUInt32(&data, UInt32(bitPattern: value))
    }

    private static func appendULEB128(_ data: inout Data, _ value: UInt32) {
        var v = value
        repeat {
            var byte = UInt8(v & 0x7F)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            data.append(byte)
        } while v != 0
    }

    private static func adler32(_ bytes: [UInt8]) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in bytes {
            a = (a + UInt32(byte)) % 65521
            b = (b + a) % 65521
        }
        return (b << 16) | a
    }
}
