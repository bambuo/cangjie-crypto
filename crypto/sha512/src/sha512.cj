/*
 * SHA-512（FIPS 180-4），纯仓颉实现。
 * 起因：stdx.crypto.digest 的 SHA512 在 macOS 上经 native 层加载 libcrypto
 * 会因安全策略 abort，故 ed25519 模块自带实现以彻底摆脱 stdx/native 依赖。
 * K 常量与轮函数对照 Go crypto/internal/fips140/sha512/sha512block.go。
 */

package cangjie_sha512

let SHA512_IV: Array<UInt64> = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
let SHA512_K: Array<UInt64> = [0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242,
    0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1,
    0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2,
    0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed, 0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6,
    0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8,
    0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72,
    0x8cc702081a6439ec, 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba,
    0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec,
    0x6c44198c4a475817]

// rotr64 循环右移 n 位，对任意 Int64 的 n 都定义良好：先把 n 对 64 取模，
// 再把 "x << (64-m)" 拆成 "(x << (63-m)) << 1"，避免移位量 64 的未定义语义。
@OverflowWrapping
func rotr64(x: UInt64, n: Int64): UInt64 {
    let m = n & 63
    return (x >> m) | ((x << (63 - m)) << 1)
}

// beU64 按 big-endian 读取 8 字节。
func beU64(p: Array<Byte>, off: Int64): UInt64 {
    var v = UInt64(0)
    for (i in 0..8) {
        v = (v << 8) | UInt64(p[off + i])
    }
    return v
}

// putBE64 按 big-endian 写入 8 字节。
@OverflowWrapping
func putBE64(out: Array<Byte>, off: Int64, v: UInt64) {
    var t = v
    var i = off + 7
    while (i >= off) {
        out[i] = UInt8(t & 0xFF)
        t = t >> 8
        i -= 1
    }
}

// sha512Block 处理一个 128 字节块，更新哈希状态 h。
@OverflowWrapping
func sha512Block(h: Array<UInt64>, p: Array<Byte>, off: Int64): Unit {
    var w = Array<UInt64>(80, repeat: 0)
    var a = h[0]
    var b = h[1]
    var c = h[2]
    var d = h[3]
    var e = h[4]
    var f = h[5]
    var g = h[6]
    var hh = h[7]

    for (i in 0..80) {
        var wi = UInt64(0)
        if (i < 16) {
            wi = beU64(p, off + i * 8)
        } else {
            // σ1(w[i-2]) + w[i-7] + σ0(w[i-15]) + w[i-16]
            let v1 = w[i - 2]
            let t1 = rotr64(v1, 19) ^ rotr64(v1, 61) ^ (v1 >> 6)
            let v2 = w[i - 15]
            let t2 = rotr64(v2, 1) ^ rotr64(v2, 8) ^ (v2 >> 7)
            wi = t1 + w[i - 7] + t2 + w[i - 16]
        }
        w[i] = wi

        // t1 = h + Σ1(e) + Ch(e,f,g) + K[i] + w[i]
        let t1 = hh + (rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)) + ((e & f) ^ (!e & g)) + SHA512_K[i] + wi
        // t2 = Σ0(a) + Maj(a,b,c)
        let t2 = (rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))

        hh = g
        g = f
        f = e
        e = d + t1
        d = c
        c = b
        b = a
        a = t1 + t2
    }

    h[0] = h[0] + a
    h[1] = h[1] + b
    h[2] = h[2] + c
    h[3] = h[3] + d
    h[4] = h[4] + e
    h[5] = h[5] + f
    h[6] = h[6] + g
    h[7] = h[7] + hh
}

// sha512 计算数据的一次性 SHA-512 摘要（64 字节），本库唯一对外接口。
@OverflowWrapping
public func sha512(data: Array<Byte>): Array<Byte> {
    var h = Array<UInt64>(8, repeat: 0)
    for (i in 0..8) {
        h[i] = SHA512_IV[i]
    }

    // 完整块
    let fullBlocks = data.size / 128
    for (bi in 0..fullBlocks) {
        sha512Block(h, data, bi * 128)
    }

    // 尾部填充：0x80 + 零 + 16 字节 big-endian 位长。
    // rem >= 112 时本块放不下长度字段，需要额外的全零块。
    let rem = data.size % 128
    let bitLen = UInt64(data.size) * 8
    let last = Array<Byte>(128, repeat: 0)
    for (i in 0..rem) {
        last[i] = data[fullBlocks * 128 + i]
    }
    last[rem] = 0x80
    if (rem < 112) {
        putBE64(last, 112, UInt64(0))
        putBE64(last, 120, bitLen)
        sha512Block(h, last, 0)
    } else {
        sha512Block(h, last, 0)
        let lenBlock = Array<Byte>(128, repeat: 0)
        putBE64(lenBlock, 112, UInt64(0))
        putBE64(lenBlock, 120, bitLen)
        sha512Block(h, lenBlock, 0)
    }

    let out = Array<Byte>(64, repeat: 0)
    for (i in 0..8) {
        putBE64(out, i * 8, h[i])
    }
    return out
}
