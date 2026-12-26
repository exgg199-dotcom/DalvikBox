#!/usr/bin/env python3
"""
Clean-room generator for Samples/HelloDalvik.apk.
Produces a spec-compliant Android APK containing:
  - Binary AndroidManifest.xml (AXML)
  - classes.dex (DEX 035 with real Adler-32 + SHA-1 checksums and Dalvik bytecode)
"""

import hashlib
import os
import struct
import zipfile
import zlib


def pack_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value != 0:
            byte |= 0x80
        out.append(byte)
        if value == 0:
            break
    return bytes(out)


def build_axml_string_pool(strings: list[str]) -> bytes:
    offsets = bytearray()
    buf = bytearray()
    for s in strings:
        offsets += struct.pack("<I", len(buf))
        u16 = s.encode("utf-16le")
        buf += struct.pack("<H", len(u16) // 2) + u16 + b"\x00\x00"
    while len(buf) % 4 != 0:
        buf.append(0)
    header_size = 28
    strings_start = header_size + len(offsets)
    chunk_size = strings_start + len(buf)
    return (
        struct.pack("<HHI", 0x0001, header_size, chunk_size)
        + struct.pack("<IIIII", len(strings), 0, 0, strings_start, 0)
        + offsets
        + buf
    )


def axml_start_elem(name_idx: int, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
    chunk_size = 16 + 20 + len(attrs) * 20
    out = bytearray()
    out += struct.pack("<HHI", 0x0102, 16, chunk_size)
    out += struct.pack("<Iiii", 1, -1, -1, name_idx)
    out += struct.pack("<HHHHHH", 20, 20, len(attrs), 0, 0, 0)
    for ns, name, raw, vtype, data in attrs:
        out += struct.pack("<iiiHBBI", ns, name, raw, 8, 0, vtype, data)
    return bytes(out)


def axml_end_elem(name_idx: int) -> bytes:
    return struct.pack("<HHIIiii", 0x0103, 16, 24, 1, -1, -1, name_idx)


def build_manifest() -> bytes:
    strings = [
        "http://schemas.android.com/apk/res/android",  # 0
        "manifest",  # 1
        "package",  # 2
        "com.dalvikbox.demo",  # 3
        "versionCode",  # 4
        "versionName",  # 5
        "1.0.0",  # 6
        "uses-sdk",  # 7
        "minSdkVersion",  # 8
        "targetSdkVersion",  # 9
        "application",  # 10
        "label",  # 11
        "Hello DalvikBox",  # 12
        "activity",  # 13
        "name",  # 14
        ".MainActivity",  # 15
        "intent-filter",  # 16
        "action",  # 17
        "android.intent.action.MAIN",  # 18
        "category",  # 19
        "android.intent.category.LAUNCHER",  # 20
    ]
    pool = build_axml_string_pool(strings)
    body = bytearray()
    body += axml_start_elem(1, [(-1, 2, 3, 0x03, 3), (0, 4, -1, 0x10, 1), (0, 5, 6, 0x03, 6)])
    body += axml_start_elem(7, [(0, 8, -1, 0x10, 24), (0, 9, -1, 0x10, 34)])
    body += axml_end_elem(7)
    body += axml_start_elem(10, [(0, 11, 12, 0x03, 12)])
    body += axml_start_elem(13, [(0, 14, 15, 0x03, 15)])
    body += axml_start_elem(16, [])
    body += axml_start_elem(17, [(0, 14, 18, 0x03, 18)])
    body += axml_end_elem(17)
    body += axml_start_elem(19, [(0, 14, 20, 0x03, 20)])
    body += axml_end_elem(19)
    body += axml_end_elem(16)
    body += axml_end_elem(13)
    body += axml_end_elem(10)
    body += axml_end_elem(1)

    total = 8 + len(pool) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + body


def invoke35c(op: int, method_idx: int, regs: list[int]) -> list[int]:
    count = len(regs)
    g = regs[4] if count > 4 else 0
    w0 = op | (g << 8) | (count << 12)
    w2 = 0
    for i, r in enumerate(regs[:4]):
        w2 |= (r & 0xF) << (i * 4)
    return [w0, method_idx, w2]


def build_dex() -> bytes:
    strings = [
        "()Ljava/lang/String;",
        "()V",
        "(I)Ljava/lang/StringBuilder;",
        "(I)V",
        "(IIII)V",
        "(Landroid/content/Context;)V",
        "(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;",
        "(Landroid/os/Bundle;)V",
        "(Landroid/view/View$OnClickListener;)V",
        "(Landroid/view/View;)V",
        "(Ljava/lang/CharSequence;)V",
        "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
        "(Ljava/lang/String;Ljava/lang/String;)I",
        "<init>",
        "Counter: ",
        "Counter: 0",
        "DalvikBox Demo",
        "Hello from Pure-Swift Dalvik VM!",
        "I",
        "Increment Counter (+1)",
        "L",
        "LI",
        "Landroid/app/Activity;",
        "Landroid/content/Context;",
        "Landroid/os/Bundle;",
        "Landroid/util/Log;",
        "Landroid/view/View$OnClickListener;",
        "Landroid/view/View;",
        "Landroid/widget/Button;",
        "Landroid/widget/LinearLayout;",
        "Landroid/widget/TextView;",
        "Landroid/widget/Toast;",
        "Lcom/dalvikbox/demo/ClickHandler;",
        "Lcom/dalvikbox/demo/MainActivity;",
        "Ljava/lang/CharSequence;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "Ljava/lang/StringBuilder;",
        "LL",
        "LLI",
        "MainActivity launched!",
        "V",
        "VI",
        "VIIII",
        "VL",
        "addView",
        "append",
        "count",
        "ctx",
        "i",
        "label",
        "makeText",
        "onClick",
        "onCreate",
        "setContentView",
        "setOnClickListener",
        "setOrientation",
        "setPadding",
        "setText",
        "setTitle",
        "show",
        "toString",
        "ILL",
        "LILL",
        "LLLI",
    ]
    types = [18, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 41]
    protos = [
        (41, 17, []),
        (42, 17, [0]),
        (43, 17, [0, 0, 0, 0]),
        (44, 17, [2]),
        (44, 17, [3]),
        (44, 17, [5]),
        (44, 17, [6]),
        (44, 17, [13]),
        (20, 15, []),
        (38, 16, [15]),
        (21, 16, [0]),
        (62, 0, [15, 15]),
        (64, 10, [2, 13, 0]),
    ]
    fields = [(11, 0, 47), (11, 9, 50), (11, 2, 48)]
    methods = [
        (1, 0, 13), (1, 4, 53), (1, 6, 54), (1, 7, 59), (4, 11, 49),
        (7, 3, 13), (7, 5, 55), (7, 7, 58), (8, 3, 13), (8, 1, 56),
        (8, 2, 57), (8, 6, 45), (9, 3, 13), (9, 7, 58), (10, 12, 51),
        (10, 0, 60), (11, 0, 13), (11, 6, 52), (12, 0, 13), (12, 4, 53),
        (14, 0, 13), (16, 0, 13), (16, 9, 46), (16, 10, 46), (16, 8, 61),
    ]

    click_init = invoke35c(0x70, 20, [0]) + [0x000E]
    click_onclick = (
        [0x4052, 0, 0x00D8, 0x0100, 0x4059, 0, 0x0122, 16]
        + invoke35c(0x70, 21, [1])
        + [0x021A, 14]
        + invoke35c(0x6E, 22, [1, 2])
        + invoke35c(0x6E, 23, [1, 0])
        + invoke35c(0x6E, 24, [1])
        + [0x020C, 0x4354, 1]
        + invoke35c(0x6E, 13, [3, 2])
        + [0x031A, 16]
        + invoke35c(0x71, 4, [3, 2])
        + [0x4354, 2, 0x0012]
        + invoke35c(0x71, 14, [3, 2, 0])
        + [0x010C]
        + invoke35c(0x6E, 15, [1])
        + [0x000E]
    )
    main_init = invoke35c(0x70, 0, [0]) + [0x000E]
    main_oncreate = (
        invoke35c(0x6F, 1, [5, 6])
        + [0x001A, 16]
        + invoke35c(0x6E, 3, [5, 0])
        + [0x011A, 40]
        + invoke35c(0x71, 4, [0, 1])
        + [0x0022, 8]
        + invoke35c(0x70, 8, [0, 5])
        + [0x1112]
        + invoke35c(0x6E, 9, [0, 1])
        + [0x0113, 24]
        + invoke35c(0x6E, 10, [0, 1, 1, 1, 1])
        + [0x0122, 9]
        + invoke35c(0x70, 12, [1, 5])
        + [0x021A, 17]
        + invoke35c(0x6E, 13, [1, 2])
        + invoke35c(0x6E, 11, [0, 1])
        + [0x0222, 9]
        + invoke35c(0x70, 12, [2, 5])
        + [0x031A, 15]
        + invoke35c(0x6E, 13, [2, 3])
        + invoke35c(0x6E, 11, [0, 2])
        + [0x0322, 11]
        + invoke35c(0x70, 16, [3])
        + [0x325B, 1, 0x355B, 2, 0x0422, 7]
        + invoke35c(0x70, 5, [4, 5])
        + [0x011A, 19]
        + invoke35c(0x6E, 7, [4, 1])
        + invoke35c(0x6E, 6, [4, 3])
        + invoke35c(0x6E, 11, [0, 4])
        + invoke35c(0x6E, 2, [5, 0])
        + [0x000E]
    )

    header_size = 112
    str_off = header_size
    typ_off = str_off + len(strings) * 4
    pro_off = typ_off + len(types) * 4
    fld_off = pro_off + len(protos) * 12
    mth_off = fld_off + len(fields) * 8
    cls_off = mth_off + len(methods) * 8
    data_off = cls_off + 2 * 32

    data = bytearray()

    def align4():
        while len(data) % 4 != 0:
            data.append(0)

    str_data_offs = []
    for s in strings:
        str_data_offs.append(data_off + len(data))
        data += pack_uleb128(len(s.encode("utf-16le")) // 2) + s.encode("utf-8") + b"\x00"
    align4()

    proto_param_offs = []
    for _, _, params in protos:
        if not params:
            proto_param_offs.append(0)
        else:
            align4()
            proto_param_offs.append(data_off + len(data))
            data += struct.pack("<I", len(params))
            for t in params:
                data += struct.pack("<H", t)
    align4()

    def add_code(regs, ins, outs, insns):
        align4()
        off = data_off + len(data)
        data.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(insns)))
        for u in insns:
            data.extend(struct.pack("<H", u))
        return off

    c_init_off = add_code(1, 1, 1, click_init)
    c_click_off = add_code(6, 2, 3, click_onclick)
    m_init_off = add_code(1, 1, 1, main_init)
    m_create_off = add_code(7, 2, 5, main_oncreate)

    align4()
    click_if_off = data_off + len(data)
    data += struct.pack("<IH", 1, 5)

    click_cd_off = data_off + len(data)
    data += pack_uleb128(0) + pack_uleb128(3) + pack_uleb128(1) + pack_uleb128(1)
    data += pack_uleb128(0) + pack_uleb128(1)
    data += pack_uleb128(1) + pack_uleb128(1)
    data += pack_uleb128(1) + pack_uleb128(1)
    data += pack_uleb128(16) + pack_uleb128(0x10001) + pack_uleb128(c_init_off)
    data += pack_uleb128(17) + pack_uleb128(1) + pack_uleb128(c_click_off)

    main_cd_off = data_off + len(data)
    data += pack_uleb128(0) + pack_uleb128(0) + pack_uleb128(1) + pack_uleb128(1)
    data += pack_uleb128(18) + pack_uleb128(0x10001) + pack_uleb128(m_init_off)
    data += pack_uleb128(19) + pack_uleb128(1) + pack_uleb128(m_create_off)
    align4()

    file_size = data_off + len(data)
    body = bytearray()
    body += struct.pack("<IIIIII", file_size, 0x70, 0x12345678, 0, 0, 0)
    body += struct.pack("<IIIIIIIIIIIIII",
                        len(strings), str_off,
                        len(types), typ_off,
                        len(protos), pro_off,
                        len(fields), fld_off,
                        len(methods), mth_off,
                        2, cls_off,
                        len(data), data_off)
    for off in str_data_offs:
        body += struct.pack("<I", off)
    for t in types:
        body += struct.pack("<I", t)
    for idx, (shorty, ret, _) in enumerate(protos):
        body += struct.pack("<III", shorty, ret, proto_param_offs[idx])
    for cls, typ, name in fields:
        body += struct.pack("<HHI", cls, typ, name)
    for cls, proto, name in methods:
        body += struct.pack("<HHI", cls, proto, name)
    body += struct.pack("<IIIIIIII", 11, 1, 14, click_if_off, 0xFFFFFFFF, 0, click_cd_off, 0)
    body += struct.pack("<IIIIIIII", 12, 1, 1, 0, 0xFFFFFFFF, 0, main_cd_off, 0)
    body += data

    sha1 = hashlib.sha1(body).digest()
    adler = zlib.adler32(sha1 + body) & 0xFFFFFFFF
    return b"dex\n035\x00" + struct.pack("<I", adler) + sha1 + body


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_dir = os.path.join(root, "Samples")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "HelloDalvik.apk")

    manifest = build_manifest()
    dex = build_dex()

    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", dex)

    print(f"Generated {out_path} ({os.path.getsize(out_path)} bytes)")
    print(f"  AndroidManifest.xml: {len(manifest)} bytes")
    print(f"  classes.dex: {len(dex)} bytes (magic={dex[:8]!r})")


if __name__ == "__main__":
    main()
