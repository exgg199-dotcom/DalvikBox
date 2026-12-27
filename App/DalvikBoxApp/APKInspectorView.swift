import SwiftUI
import DalvikCore

struct APKInspectorView: View {
    @ObservedObject var workspace: APKWorkspaceModel

    var body: some View {
        NavigationStack {
            if let pkg = workspace.activePackage {
                List {
                    Section("Paket Özeti") {
                        LabeledContent("Uygulama", value: pkg.manifest.applicationLabel)
                        LabeledContent("Paket Adı", value: pkg.manifest.packageName)
                        LabeledContent("Sürüm", value: "\(pkg.manifest.versionName) (\(pkg.manifest.versionCode))")
                        if let launcher = pkg.manifest.launcherActivity {
                            LabeledContent("Ana Activity", value: launcher)
                        }
                        if let minSdk = pkg.manifest.minSdkVersion {
                            LabeledContent("Min SDK", value: "API \(minSdk)")
                        }
                        if let targetSdk = pkg.manifest.targetSdkVersion {
                            LabeledContent("Target SDK", value: "API \(targetSdk)")
                        }
                        LabeledContent("Boyut", value: ByteCountFormatter.string(fromByteCount: Int64(pkg.fileSize), countStyle: .file))
                    }

                    Section("AndroidManifest.xml (Çözümlenmiş)") {
                        NavigationLink("Binary XML Ağacını Görüntüle") {
                            ScrollView([.horizontal, .vertical]) {
                                Text(pkg.manifest.prettyXML)
                                    .font(.caption.monospaced())
                                    .textSelection(.enabled)
                                    .padding()
                            }
                            .navigationTitle("AndroidManifest.xml")
                        }
                    }

                    if !pkg.manifest.permissions.isEmpty {
                        Section("İzinler (\(pkg.manifest.permissions.count))") {
                            ForEach(pkg.manifest.permissions, id: \.self) { perm in
                                Text(perm)
                                    .font(.caption.monospaced())
                            }
                        }
                    }

                    if !pkg.nativeLibraries.isEmpty {
                        Section("Yerel ELF64 Kütüphaneleri (.so · \(pkg.nativeLibraries.count))") {
                            ForEach(pkg.nativeLibraries, id: \.self) { libPath in
                                NavigationLink(libPath) {
                                    ELFInspectorDetailView(pkg: pkg, libPath: libPath)
                                }
                                .font(.caption.monospaced())
                            }
                        }
                    }

                    Section("DEX Sınıfları & Dalvik Bytecode") {
                        ForEach(Array(pkg.dexFiles.enumerated()), id: \.offset) { dexIndex, dex in
                            NavigationLink("classes\(dexIndex == 0 ? "" : "\(dexIndex + 1)").dex — \(dex.classes.count) sınıf (v\(dex.version))") {
                                DEXClassListView(dex: dex)
                            }
                        }
                    }

                    Section("APK Arşiv İçeriği (\(pkg.archive.entries.count) dosya)") {
                        NavigationLink("Dosya Listesini Aç") {
                            List(pkg.archive.entries) { entry in
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.path)
                                        .font(.caption.monospaced())
                                    Text("\(entry.uncompressedSize) bayt · \(entry.compressionMethod == 0 ? "STORE" : "DEFLATE")")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .navigationTitle("APK Dosyaları")
                        }
                    }
                }
                .navigationTitle("APK İnceleyici")
            } else {
                ContentUnavailableView(
                    "İncelenecek APK Yok",
                    systemImage: "doc.questionmark",
                    description: Text("Önce Uygulamalar sekmesinden bir APK seçin.")
                )
            }
        }
    }
}

private struct DEXClassListView: View {
    let dex: DEXFile
    @State private var query: String = ""

    private var filteredClasses: [DEXClassDef] {
        if query.isEmpty { return dex.classes }
        return dex.classes.filter { $0.displayName.localizedCaseInsensitiveContains(query) }
    }

    var body: some View {
        List(filteredClasses) { cls in
            NavigationLink {
                DEXClassDetailView(classDef: cls, dex: dex)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text(cls.displayName)
                        .font(.subheadline.monospaced())
                    Text("\(cls.allMethods.count) metod · \(cls.instanceFields.count + cls.staticFields.count) alan")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .searchable(text: $query, prompt: "Sınıf ara...")
        .navigationTitle("DEX Sınıfları")
    }
}

private struct DEXClassDetailView: View {
    let classDef: DEXClassDef
    let dex: DEXFile

    var body: some View {
        List {
            if let superName = classDef.superclassName {
                Section("Üst Sınıf") {
                    Text(DEXFile.descriptorToJavaName(superName))
                        .font(.caption.monospaced())
                }
            }

            if !classDef.instanceFields.isEmpty || !classDef.staticFields.isEmpty {
                Section("Alanlar") {
                    ForEach(classDef.staticFields + classDef.instanceFields) { field in
                        Text("\(field.isStatic ? "static " : "")\(field.field.name): \(field.field.typeName)")
                            .font(.caption.monospaced())
                    }
                }
            }

            Section("Metodlar & Dalvik Disassembly") {
                ForEach(classDef.allMethods) { method in
                    NavigationLink {
                        ScrollView([.horizontal, .vertical]) {
                            Text(DEXDisassembler.disassemble(method: method, in: dex))
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                                .padding()
                        }
                        .navigationTitle(method.method.name)
                    } label: {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(method.method.name)
                                .font(.subheadline.monospaced().bold())
                            Text(method.method.descriptor)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle(classDef.displayName.components(separatedBy: ".").last ?? classDef.displayName)
    }
}

private struct ELFInspectorDetailView: View {
    let pkg: APKPackage
    let libPath: String
    @State private var image: ELF64Image?
    @State private var errorText: String?

    var body: some View {
        List {
            if let image {
                Section("ELF Özeti") {
                    LabeledContent("Mimari", value: image.architectureName)
                    LabeledContent("Dosya Boyutu", value: ByteCountFormatter.string(fromByteCount: Int64(image.fileSize), countStyle: .file))
                    LabeledContent("Relokasyon", value: "\(image.relocations.count + image.relrRelocations.count)")
                    LabeledContent("Dışa Aktarım", value: "\(image.exportedSymbols.count)")
                    LabeledContent("İçe Aktarım", value: "\(image.importedSymbolNames.count)")
                }

                Section("iOS 16 KiB Sayfa Planı") {
                    LabeledContent("Toplam 16 KiB Sayfa", value: "\(image.pageReport16K.totalMapped16KPages)")
                    LabeledContent("Min Segment Hizası", value: "\(image.pageReport16K.minSegmentAlign) bayt")
                    HStack {
                        Text("RWX Çakışması")
                        Spacer()
                        Text(image.pageReport16K.is16KClean ? "Temiz (0)" : "\(image.pageReport16K.conflictingRWXPages) sayfa")
                            .foregroundStyle(image.pageReport16K.is16KClean ? .green : .orange)
                            .fontWeight(.semibold)
                    }
                }

                if !image.neededLibraries.isEmpty {
                    Section("DT_NEEDED Bağımlılıkları (\(image.neededLibraries.count))") {
                        ForEach(image.neededLibraries, id: \.self) { dep in
                            Text(dep)
                                .font(.caption.monospaced())
                        }
                    }
                }

                if !image.jniExportedSymbols.isEmpty {
                    Section("JNI Sembolleri (\(image.jniExportedSymbols.count))") {
                        ForEach(image.jniExportedSymbols.prefix(100)) { sym in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(sym.name)
                                    .font(.caption.monospaced())
                                Text(String(format: "vaddr: 0x%llX", sym.value))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } else if let errorText {
                Text(errorText)
                    .foregroundStyle(.red)
            } else {
                ProgressView("ELF64 analiz ediliyor...")
            }
        }
        .navigationTitle(libPath.components(separatedBy: "/").last ?? libPath)
        .task {
            let loaded: Result<ELF64Image, Error> = await Task.detached(priority: .userInitiated) {
                do {
                    let data = try pkg.archive.extract(libPath, verifyCRC: false)
                    return .success(try ELF64Image(path: libPath, data: data))
                } catch {
                    return .failure(error)
                }
            }.value
            switch loaded {
            case .success(let img): image = img
            case .failure(let err): errorText = err.localizedDescription
            }
        }
    }
}
