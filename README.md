# DalvikBox

**DalvikBox**, iPhone (iOS) için **%100 sıfırdan (clean-room)**, başka hiçbir uygulamanın veya üçüncü parti kütüphanenin kodunu kullanmadan saf Swift ile geliştirilmiş, **MIT lisanslı açık kaynak** bir Android `.apk` çalıştırıcı, Dalvik bytecode yorumlayıcısı ve APK inceleyicisidir.

> **English Summary:** DalvikBox is an open-source (MIT), 100% clean-room, zero-dependency pure-Swift Android `.apk` runner, Dalvik VM interpreter, and APK/DEX inspector for iOS. It runs without JIT compilation so it works on non-jailbroken iPhones via standard sideloading.

---

## Özellikler / Features

- **%100 Sıfırdan Saf Swift (Zero Third-Party Code):** Harici paket veya kopyalanmış kod yok (`Package.swift` içinde `dependencies: []`).
- **JIT Gerektirmeyen Dalvik VM:** Saf Swift kayıt tabanlı (register-based) Dalvik bytecode yorumlayıcısı — jailbreak veya AltJIT olmadan normal sideload (AltStore, SideStore, Sideloadly, TrollStore) ile iPhone'da çalışır.
- **Gerçek `.apk` Çözümleme:**
  - Clean-room PKZIP / CRC-32 / RFC 1951 DEFLATE okuyucu ([`APKArchive.swift`](Sources/DalvikCore/APKArchive.swift))
  - Android Binary XML (`AndroidManifest.xml`) çözücü ve XML görüntüleyici ([`AXMLParser.swift`](Sources/DalvikCore/AXMLParser.swift))
  - `resources.arsc` kaynak tablosu okuyucu ([`ARSCParser.swift`](Sources/DalvikCore/ARSCParser.swift))
  - `classes.dex` (v035–v041) ayrıştırıcı ve **Dalvik Disassembler** ([`DEXFile.swift`](Sources/DalvikCore/DEXFile.swift), [`DEXDisassembler.swift`](Sources/DalvikCore/DEXDisassembler.swift))
- **Android UI -> SwiftUI Köprüsü:** `Activity`, `LinearLayout`, `ScrollView`, `TextView`, `Button`, `EditText`, `Toast`, `Log` (canlı Logcat), `Color` ve temel `java.lang.*` / `java.util.*` sınıfları ([`AndroidRuntimeBridge.swift`](Sources/DalvikCore/AndroidRuntimeBridge.swift)).
- **Dahili Gerçek Demo APK:** Uygulama açıldığında doğrudan çalıştırabileceğiniz, gerçek Dalvik bytecode içeren dahili `HelloDalvik.apk` (ayrıca `Samples/HelloDalvik.apk` olarak repoda mevcuttur).
- **iOS Dosyalar Entegrasyonu:** iPhone'daki Dosyalar uygulamasından herhangi bir `.apk` dosyasını içe aktarabilir veya doğrudan "DalvikBox ile Aç" diyebilirsiniz.

---

## Teknik Sınırlar (Şeffaf Bilgilendirme)

DalvikBox, açık kaynak ve sıfırdan yazılmış bir saf Dalvik çalışma zamanıdır:
- **Çalıştırabildikleri:** Saf Dalvik/Java bytecode ile yazılmış ve desteklenen Android widget/API alt kümesini kullanan temel Android `.apk` uygulamaları; ayrıca **herhangi bir `.apk` dosyasının** manifest, izin, dosya listesi ve Dalvik bytecode disassembly incelemesi.
- **Desteklenmeyenler:** Yerel ARM64/Linux `.so` kütüphanelerine (NDK/JNI), Google Play Servislerine, OpenGL/Vulkan oyun motorlarına veya tüm Android OS sistem servislerine bağımlı ticari uygulamalar (WhatsApp, Instagram, oyunlar vb.). Bu tür bir APK açıldığında DalvikBox kullanıcıyı açıkça bilgilendirir ve eksik API çağrılarını canlı Logcat konsolunda listeler.

---

## `.ipa` Dosyasını Oluşturma

### Yöntem 1: GitHub Actions ile Otomatik `.ipa` (Mac Gerekmez)

1. Bu projeyi kendi GitHub hesabınızda bir repoya yükleyin.
2. GitHub'da **Actions** sekmesini açın (veya `main` dalına push yapın).
3. **`Build iOS IPA & Test`** iş akışı otomatik olarak:
   - `swift test` ile `DalvikCore` birim testlerini çalıştırır,
   - `macos-15` üzerinde Xcode ile `DalvikBox.app` derler,
   - İmzasız **`DalvikBox.ipa`** dosyasını **Artifacts** bölümüne yükler (ve `v*` etiketiyle push edildiğinde otomatik GitHub Release oluşturur).
4. İndirdiğiniz `DalvikBox.ipa` dosyasını **AltStore**, **SideStore**, **Sideloadly** veya **TrollStore** ile iPhone'unuza kurabilirsiniz.

### Yöntem 2: Mac Üzerinde Yerel Derleme

```bash
brew install xcodegen
./scripts/build-ipa.sh
```

Çıktı: `build/DalvikBox.ipa`

### Birim Testlerini Çalıştırma

```bash
swift test
```

---

## Proje Yapısı

```text
DalvikBox/
├── Package.swift                          # Sıfır bağımlılıklı DalvikCore Swift Paketi
├── project.yml                            # XcodeGen iOS uygulama yapılandırması
├── LICENSE                                # MIT Lisansı
├── Sources/DalvikCore/
│   ├── BinaryReader.swift                 # Little-endian, ULEB128/SLEB128, MUTF-8 okuyucu
│   ├── DeflateInflater.swift              # Clean-room RFC 1951 DEFLATE & CRC-32
│   ├── APKArchive.swift                   # PKZIP / APK arşiv çıkarıcı
│   ├── AXMLParser.swift                   # Binary AndroidManifest.xml ayrıştırıcı
│   ├── ARSCParser.swift                   # resources.arsc string tablosu okuyucu
│   ├── DEXFile.swift                      # DEX 035-041 bytecode ayrıştırıcı
│   ├── DEXDisassembler.swift              # Dalvik assembly disassembler
│   ├── DalvikVM.swift                     # Saf Swift JIT'siz Dalvik VM yorumlayıcısı
│   ├── AndroidRuntimeBridge.swift         # Android UI & Java stdlib köprüsü
│   ├── APKPackage.swift                   # APK yükleyici & çalışma zamanı yöneticisi
│   └── SampleAPKBuilder.swift             # Dahili gerçek demo APK sentezleyici
├── App/DalvikBoxApp/                      # iOS 17+ SwiftUI uygulaması
├── Tests/DalvikCoreTests/                 # Uçtan uca XCTest birim testleri
├── Samples/HelloDalvik.apk                # Test edilebilir örnek gerçek APK
├── scripts/
│   ├── build-ipa.sh                       # macOS imzasız .ipa derleyici
│   └── generate_sample_apk.py             # Örnek APK üretici betik
└── .github/workflows/build-ipa.yml        # GitHub Actions otomatik .ipa CI/CD
```

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında açık kaynak olarak sunulmaktadır.
