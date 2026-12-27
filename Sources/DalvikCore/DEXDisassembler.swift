import Foundation

/// Human-readable Dalvik bytecode disassembler for inspecting DEX methods inside the iOS app.
public enum DEXDisassembler {
    public static func disassemble(method: DEXEncodedMethod, in dex: DEXFile) -> String {
        guard let code = dex.codeItem(for: method) else {
            return "; \(method.isNative ? "native" : "abstract") method (no Dalvik bytecode)"
        }
        var lines: [String] = []
        lines.append(".method \(method.method.name)\(method.method.descriptor)")
        lines.append("    .registers \(code.registersSize)  ; ins=\(code.insSize), outs=\(code.outsSize)")

        let insns = code.instructions
        var pc = 0
        while pc < insns.count {
            let w0 = insns[pc]
            let op = UInt8(w0 & 0xFF)
            let a4 = Int((w0 >> 8) & 0x0F)
            let b4 = Int((w0 >> 12) & 0x0F)
            let aa = Int((w0 >> 8) & 0xFF)

            let (mnemonic, width) = decodeInstruction(
                op: op,
                w0: w0,
                a4: a4,
                b4: b4,
                aa: aa,
                pc: pc,
                insns: insns,
                dex: dex
            )
            lines.append(String(format: "    %04X: %@", pc, mnemonic))
            pc += max(1, width)
        }
        lines.append(".end method")
        return lines.joined(separator: "\n")
    }

    private static func decodeInstruction(
        op: UInt8,
        w0: UInt16,
        a4: Int,
        b4: Int,
        aa: Int,
        pc: Int,
        insns: [UInt16],
        dex: DEXFile
    ) -> (String, Int) {
        func w(_ offset: Int) -> UInt16 {
            pc + offset < insns.count ? insns[pc + offset] : 0
        }
        func str(_ idx: Int) -> String {
            idx < dex.strings.count ? "\"\(dex.strings[idx])\"" : "string@\(idx)"
        }
        func typ(_ idx: Int) -> String {
            idx < dex.types.count ? dex.types[idx] : "type@\(idx)"
        }
        func fld(_ idx: Int) -> String {
            guard idx < dex.fields.count else { return "field@\(idx)" }
            let f = dex.fields[idx]
            return "\(f.className)->\(f.name):\(f.typeName)"
        }
        func mth(_ idx: Int) -> String {
            guard idx < dex.methods.count else { return "method@\(idx)" }
            let m = dex.methods[idx]
            return "\(m.className)->\(m.name)\(m.descriptor)"
        }

        switch op {
        case 0x00: return ("nop", 1)
        case 0x01: return ("move v\(a4), v\(b4)", 1)
        case 0x02: return ("move/from16 v\(aa), v\(w(1))", 2)
        case 0x07: return ("move-object v\(a4), v\(b4)", 1)
        case 0x08: return ("move-object/from16 v\(aa), v\(w(1))", 2)
        case 0x0A: return ("move-result v\(aa)", 1)
        case 0x0B: return ("move-result-wide v\(aa)", 1)
        case 0x0C: return ("move-result-object v\(aa)", 1)
        case 0x0D: return ("move-exception v\(aa)", 1)
        case 0x0E: return ("return-void", 1)
        case 0x0F: return ("return v\(aa)", 1)
        case 0x10: return ("return-wide v\(aa)", 1)
        case 0x11: return ("return-object v\(aa)", 1)
        case 0x12:
            let lit = Int(Int8(bitPattern: UInt8(w0 >> 8)) >> 4)
            return ("const/4 v\(a4), #\(lit)", 1)
        case 0x13:
            let lit = Int(Int16(bitPattern: w(1)))
            return ("const/16 v\(aa), #\(lit)", 2)
        case 0x14:
            let bits = UInt32(w(1)) | (UInt32(w(2)) << 16)
            return (String(format: "const v%d, #0x%08X", aa, bits), 3)
        case 0x15:
            return (String(format: "const/high16 v%d, #0x%04X0000", aa, w(1)), 2)
        case 0x1A:
            return ("const-string v\(aa), \(str(Int(w(1))))", 2)
        case 0x1B:
            let idx = Int(UInt32(w(1)) | (UInt32(w(2)) << 16))
            return ("const-string/jumbo v\(aa), \(str(idx))", 3)
        case 0x1C:
            return ("const-class v\(aa), \(typ(Int(w(1))))", 2)
        case 0x1F:
            return ("check-cast v\(aa), \(typ(Int(w(1))))", 2)
        case 0x20:
            return ("instance-of v\(a4), v\(b4), \(typ(Int(w(1))))", 2)
        case 0x21:
            return ("array-length v\(a4), v\(b4)", 1)
        case 0x22:
            return ("new-instance v\(aa), \(typ(Int(w(1))))", 2)
        case 0x23:
            return ("new-array v\(a4), v\(b4), \(typ(Int(w(1))))", 2)
        case 0x27:
            return ("throw v\(aa)", 1)
        case 0x28:
            let delta = Int(Int8(bitPattern: UInt8(aa)))
            return (String(format: "goto :%04X", pc + delta), 1)
        case 0x29:
            let delta = Int(Int16(bitPattern: w(1)))
            return (String(format: "goto/16 :%04X", pc + delta), 2)
        case 0x32...0x37:
            let names = ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"]
            let delta = Int(Int16(bitPattern: w(1)))
            return (String(format: "%@ v%d, v%d, :%04X", names[Int(op - 0x32)], a4, b4, pc + delta), 2)
        case 0x38...0x3D:
            let names = ["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"]
            let delta = Int(Int16(bitPattern: w(1)))
            return (String(format: "%@ v%d, :%04X", names[Int(op - 0x38)], aa, pc + delta), 2)
        case 0x52...0x58:
            return ("iget v\(a4), v\(b4), \(fld(Int(w(1))))", 2)
        case 0x59...0x5F:
            return ("iput v\(a4), v\(b4), \(fld(Int(w(1))))", 2)
        case 0x60...0x66:
            return ("sget v\(aa), \(fld(Int(w(1))))", 2)
        case 0x67...0x6D:
            return ("sput v\(aa), \(fld(Int(w(1))))", 2)
        case 0x6E...0x72:
            let names = ["invoke-virtual", "invoke-super", "invoke-direct", "invoke-static", "invoke-interface"]
            let count = b4
            let g = a4
            let w2 = w(2)
            let regs = [Int(w2 & 0xF), Int((w2 >> 4) & 0xF), Int((w2 >> 8) & 0xF), Int((w2 >> 12) & 0xF), g]
            let argList = regs.prefix(min(count, 5)).map { "v\($0)" }.joined(separator: ", ")
            return ("\(names[Int(op - 0x6E)]) {\(argList)}, \(mth(Int(w(1))))", 3)
        case 0x74...0x78:
            let names = ["invoke-virtual/range", "invoke-super/range", "invoke-direct/range", "invoke-static/range", "invoke-interface/range"]
            let start = Int(w(2))
            let end = start + max(0, aa - 1)
            return ("\(names[Int(op - 0x74)]) {v\(start)..v\(end)}, \(mth(Int(w(1))))", 3)
        case 0x90...0xAF:
            let bb = Int(w(1) & 0xFF)
            let cc = Int((w(1) >> 8) & 0xFF)
            return (String(format: "binop(0x%02X) v%d, v%d, v%d", op, aa, bb, cc), 2)
        case 0xB0...0xCF:
            return (String(format: "binop/2addr(0x%02X) v%d, v%d", op, a4, b4), 1)
        case 0xD0...0xD7:
            let lit = Int(Int16(bitPattern: w(1)))
            return (String(format: "binop/lit16(0x%02X) v%d, v%d, #%d", op, a4, b4, lit), 2)
        case 0xD8...0xE2:
            let bb = Int(w(1) & 0xFF)
            let lit = Int(Int8(bitPattern: UInt8((w(1) >> 8) & 0xFF)))
            let opName: String = switch op {
            case 0xD8: "add-int/lit8"
            case 0xD9: "rsub-int/lit8"
            case 0xDA: "mul-int/lit8"
            case 0xDB: "div-int/lit8"
            case 0xDC: "rem-int/lit8"
            default: String(format: "lit8(0x%02X)", op)
            }
            return ("\(opName) v\(aa), v\(bb), #\(lit)", 2)
        default:
            return (String(format: "op_0x%02X (w0=0x%04X)", op, w0), 1)
        }
    }
}
