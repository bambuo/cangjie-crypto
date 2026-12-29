/*
 * hex 编解码工具。
 */

package cangjie_hex

// hexNibble 把一个 hex 字符转成 4 bit 值。
//
// Throws:
// IllegalArgumentException - c 不是 [0-9a-fA-F]
func hexNibble(c: UInt8): Int64 {
    if (c >= 0x30 && c <= 0x39) {
        return Int64(c - 0x30)
    }
    if (c >= 0x61 && c <= 0x66) {
        return Int64(c - 0x61) + 10
    }
    if (c >= 0x41 && c <= 0x46) {
        return Int64(c - 0x41) + 10
    }
    throw IllegalArgumentException("invalid hex char")
}

// hexToBytes 把 hex 字符串解码为字节串。输入长度为奇数时按 s.size / 2 只解码前缀。
//
// Throws:
// IllegalArgumentException - 输入含非 hex 字符
public func hexToBytes(s: String): Array<Byte> {
    let n = s.size / 2
    let out = Array<Byte>(n, repeat: 0)
    for (i in 0..n) {
        let hi = hexNibble(s[2 * i])
        let lo = hexNibble(s[2 * i + 1])
        out[i] = UInt8(hi * 16 + lo)
    }
    return out
}

// bytesToHex 把字节串编码为小写 hex 字符串。
public func bytesToHex(b: Array<Byte>): String {
    let hexChars = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f"]
    let sb = StringBuilder()
    for (i in 0..b.size) {
        sb.append(hexChars[Int64(b[i] >> 4)])
        sb.append(hexChars[Int64(b[i] & 0xF)])
    }
    return sb.toString()
}
