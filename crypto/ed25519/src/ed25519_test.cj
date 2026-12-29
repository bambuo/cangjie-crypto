/*
 * Ed25519 回归测试：3 组 RFC 8032 §7.1 官方向量 + 7 组 Go 标准库 oracle 随机向量。
 * （SHA-512 用例已随库拆分到 crypto/sha512/src/sha512_test.cj）
 * 期望值全部由 Go 1.27 crypto/ed25519 生成。
 */

package cangjie_ed25519

import std.collection.ArrayList
import std.math.numeric.BigInt
import cangjie_hex.hexToBytes
import cangjie_hex.bytesToHex

struct TestVec {
    let seed: String
    let msg: String
    let pubKey: String
    let sig: String

    public init(seed: String, msg: String, pubKey: String, sig: String) {
        this.seed = seed
        this.msg = msg
        this.pubKey = pubKey
        this.sig = sig
    }
}

let TEST_VECS = [
    TestVec("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    TestVec("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "72",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    TestVec("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "af82",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    TestVec("0035bd2d907ede9b7ac66e8f0355e4462daee3a5097d5d80e8bf261b204a933f", "",
        "1cfb459083abef8fb5d16d3b5fad4648cc86c8c111b09f26a5ae914a827c18a3",
        "308949151ef78b02b776825ef9c6aab863cec37e3118a1f8193a6fb848dc8f59e57648910ede9381e719259e6ceafe0f3365e3bc9b3da463b47743f043cd520a"),
    TestVec("e6db253497561016113055d5500a521de2caacea32a007d834e519d3ce95fad8",
        "eb7d499c9a8c5a64a39240bfb1cebf43589074d7213a927a2d58c40088f848697f5c3539488f30d03ad1a5e468d51ce77dd5574b08",
        "6fe4eb7f5396842db3038f5b308b071efc4e8249b8c84eec02661e963740ba7b",
        "57960af3a12409e868fb62b4c302fa035d580f78f37634c381e2a7c9d24d60f32a569b8b9412e1fa5b14090012b433f313f8f9850d1a3ee54ff0114954256c0b"),
    TestVec("866e407fb6a3c9cfa092221613c1211ffe8816db33566538a1a14622f596f263",
        "800cf81cde375c35e997e4fb2ccb34021e130bd9bef007650a705d7b2c6301d26a7955a0eaa887c4ef0fe5351e6fac6a3b53b29103ccbf39c767d4c1b3009bf42c4759fc761f3560d45f21fe043acc8a5666363acde6a7a43117000a60e9c944e4d00d97a302f1615f99",
        "973663ae6057fc402afa71aeedbb822f0dd9e8a376afb3556252c274c311feba",
        "da5dc58e5df0c549b8dd94d7a1986151d777f3123b4d8b3d068f0f47d7786db250d0425060f8e1906c3d46b98be74cd3136cd0ea1b4da1eb3fc87efdbc05f901"),
    TestVec("db62e3a6641de9717247c14230e791c55b9d177ac6a3648065966d2652f3b56c",
        "bc8e61053e238b4c95cac79e7da85dae311044f531f1d3c855c73e6f7bf17e051ad37d0076e64a20a5ff2381313839d61374fb82c119a88c6d7845c4c5a0990c3ee085f301816a31fa8944c7d17aa3a3f1d11c8b7e19a29da8c7c318adb184d75083e42e903093382d9be7e6c24994a619d45c210d8892ac284e26a26a0ec30789a3752d5f186d239f38d7be3ce5681d2ff6a88f025b73e6425e90c1ca25fa",
        "1d9ca3bb49a59ca4c219731f9aeef0ecbc77bce87f04334ebef11e5f0d3d1640",
        "d94021a1e53671374d14f49b5ad2906ee90163016439dd6e69c7e9e4903ab2c592ecc99823685c22df9b4185abebebbd8f0c4f5446a53d4ec9bc8a63cb6d5e03"),
    TestVec("b1fa58a5a82d6e813421538318bd86d063d620ff63e321149c822c3189fbb703",
        "8d30f600dc7723925f23f308c957b8ebbf6eaab5da7c7ef06cafee9b66b7175476ee048431c75a29292bda3e8ad5c833066e714f142e96d3b13a34ba3eae303487b72b245ad1a30102a3cebb530cbc85fed9559f5b16bdb3177d586be2955a079c7e642e3cf9824bbef01f1c28566ae3f446093383b81bceae43f5a30621c23d945c1c7e4feef6bf2ef36f9a9569c5b4f8cbee270c9543c47cbe4827d64c7e8632749d1d4eb9e8d1b4b5d10c20c2ade1ae6677238cfa597a82f78cd393af9edc5c9bb2aa1105abca9195483017eec9df60694266",
        "9358dace02722b83419235267fbb8251ccf8928e6852a6acd72d90af8b27b4e6",
        "370ca84d7bc628efc8be39c830e24219f86073db4d84631a1f0e103deb8578adff24f982e625148eea5da5b7cb2ceed9ae6117e289fe2cea7293eeaccd0a0508"),
    TestVec("f0a4d2f9b5786e4d47a99480ad9f72ef40b06f8a54184e2b8bc8c7c8cc464124",
        "ad702e4e4a9d16ec69d63a438f9e6af1de6ea5872887b36cde3fb01695bc4b54a1bbcfa1bcfad2ba57b283f2640d895dc9da6a840f36764774c7c921e8c0080b048cad85b4bca86b02b3483afcb206fe9db9a9b56ea3866d3caf75aa831f9fc616d9ac9a5a2216846a1eb106d28184ad3f595aff90098ba594c1326e70d2ea8662895eb6abad4c68faef15b6d3b2ba5514b6d37e4660ed848da820e372f4ab1f7f4d51acd615e6b9b10f3dd82a68d048bafc17fd8e0c18af68eabe522dc81576cafb3cd041ed355837cb4750828a588fffbee6b6447899967be983b3aa683745974ece4f3a0a6cc9ee08d303d62df3ff508cfc8a9fefad78f87fb0e3ff738b4ecb622feb13b276d6ad",
        "0589f013945b18015234eb1d34ee501f0d4d087a2daacd70a319520dfc09d2f9",
        "9b3b5208ac923ce990eb9d713352a2f2e42bf825e1023188b312513813a9d070d868dc10764e1b8a20824b6123494c764285594b5fcee62a1be3a913f5353502"),
    TestVec("e758a1c423f405f354b87adf60f31e9106f88997711da8ff2a5fd5da7d1ee1ce", "e9100a2233c356a19c6dd243f72dd7b9b6c8",
        "5381c2e13c2edc4a904fbaf8eab5c9e5fc34185710c3525a23630af93fdded02",
        "52fb2b7ac1a6b33786e50feb0040993fc6c9dafb9f660a1c1593e03af4aa75064d0bd0a58a69c2e91faa7aadef9d6424de6b8bd566d10c2dc3cdea36a416050e")
]

func expectHex(label: String, got: Array<Byte>, want: String): Unit {
    let gotHex = bytesToHex(got)
    if (gotHex != want) {
        throw IllegalArgumentException("${label} mismatch: got ${gotHex}, want ${want}")
    }
}

@Test
func testKeygenSignVerify(): Unit {
    for (i in 0..TEST_VECS.size) {
        let v = TEST_VECS[i]
        let seed = hexToBytes(v.seed)
        let msg = hexToBytes(v.msg)
        let pubWant = hexToBytes(v.pubKey)
        let sigWant = hexToBytes(v.sig)

        if (let Some(p) <- newKeyFromSeed(seed)) {
            expectHex("vec ${i} pubkey", p.publicKey, v.pubKey)
            let sig = sign(p, msg)
            expectHex("vec ${i} sig", sig, v.sig)
            if (!verify(pubWant, msg, sig)) {
                throw IllegalArgumentException("vec ${i} verify failed")
            }
            // 篡改消息后必须验签失败
            if (msg.size > 0) {
                let badMsg = sliceBytes(msg, 0, msg.size)
                badMsg[0] = badMsg[0] ^ 1
                if (verify(pubWant, badMsg, sig)) {
                    throw IllegalArgumentException("vec ${i} tampered verify should fail")
                }
            }
            // 篡改签名后必须验签失败
            let badSig = sliceBytes(sigWant, 0, 64)
            badSig[0] = badSig[0] ^ 1
            if (verify(pubWant, msg, badSig)) {
                throw IllegalArgumentException("vec ${i} bad sig verify should fail")
            }
        } else {
            throw IllegalArgumentException("vec ${i} newKeyFromSeed failed")
        }
    }
}

@Test
func testBadLengths(): Unit {
    // seed 长度错误
    if (let Some(_) <- newKeyFromSeed(Array<Byte>(31, repeat: 0))) {
        throw IllegalArgumentException("bad seed length should fail")
    }
    // 公钥长度错误
    if (verify(Array<Byte>(31, repeat: 0), Array<Byte>(), Array<Byte>(64, repeat: 0))) {
        throw IllegalArgumentException("bad pubkey length should fail")
    }
    // 签名长度错误
    if (let Some(p) <- newKeyFromSeed(Array<Byte>(32, repeat: 1))) {
        if (verify(p.publicKey, Array<Byte>(1, repeat: 0), Array<Byte>(63, repeat: 0))) {
            throw IllegalArgumentException("bad sig length should fail")
        }
    }
}

@Test
func testScalarMultConsistency(): Unit {
    // 固定基查表标量乘与变基标量乘结果必须一致
    var two = Scalar()
    let b2 = Array<Byte>(32, repeat: 0)
    b2[0] = 2
    two.setCanonicalBytes(b2)
    var pTable = Point()
    pTable.scalarBaseMult(two)
    var pVar = Point()
    pVar.add(GENERATOR, GENERATOR)
    if (pTable.equal(pVar) != 1) {
        throw IllegalArgumentException("scalarBaseMult(2) != G + G")
    }
    // 1·B == B
    var one = Scalar()
    let b1 = Array<Byte>(32, repeat: 0)
    b1[0] = 1
    one.setCanonicalBytes(b1)
    var pOne = Point()
    pOne.scalarBaseMult(one)
    if (pOne.equal(GENERATOR) != 1) {
        throw IllegalArgumentException("scalarBaseMult(1) != G")
    }
}

@Test
func testGeneratorConstant(): Unit {
    // 生成元编码回读必须等价
    var g = Point()
    g.setBytes(GENERATOR.bytes())
    if (g.equal(GENERATOR) != 1) {
        throw IllegalArgumentException("generator roundtrip failed")
    }
    // 恒等元 + 生成元 = 生成元
    var sum = Point()
    sum.add(IDENTITY, GENERATOR)
    if (sum.equal(GENERATOR) != 1) {
        throw IllegalArgumentException("identity + generator != generator")
    }
}

// ==================== 以下为安全审计后补充的回归测试 ====================

func check(cond: Bool, msg: String): Unit {
    if (!cond) {
        throw IllegalArgumentException(msg)
    }
}
// ---- BEGIN generated: scalar test helpers ----
// 测试辅助：构造边界向量用 BigInt（L_BIG 由 Python 精确生成，不手抄）。BigInt 只出现在测试里，
// 生产代码的 Scalar 不依赖它。

let L_BIG: BigInt = BigInt.parse("7237005577332262213973186563042994240857116359379907606001950938285454250989")

func leBytesToBigInt(x: Array<Byte>): BigInt {
    var v = BigInt(0)
    for (i in 0..x.size) {
        v = v + (BigInt(Int64(x[i])) << (i * 8))
    }
    return v
}

func bigIntToLE32(n: BigInt): Array<Byte> {
    let out = Array<Byte>(32, repeat: 0)
    let be = n.toBytes()
    check(be.size <= 32, "bigIntToLE32: value does not fit in 32 bytes")
    for (i in 0..be.size) {
        out[i] = be[be.size - 1 - i]
    }
    return out
}

// 从 32 字节 LE 十六进制构造规范标量。

func scalarFromHex(h: String): Scalar {
    var s = Scalar()
    check(s.setCanonicalBytes(hexToBytes(h)), "scalarFromHex: non-canonical ${h}")
    return s
}
// ---- END generated: scalar test helpers ----

@Test
func testConstantTimeHelpersBranchless(): Unit {
    // ctByteEq：全位宽折叠，含仅高位不同的情况
    check(ctByteEq(0, 0) == 1, "ctByteEq(0,0)")
    check(ctByteEq(0x80, 0x80) == 1, "ctByteEq(0x80,0x80)")
    check(ctByteEq(1, 2) == 0, "ctByteEq(1,2)")
    check(ctByteEq(0, 0x80) == 0, "ctByteEq(0,0x80) 仅 bit7 不同")
    check(ctByteEq(0xFF, 0x7F) == 0, "ctByteEq(0xFF,0x7F)")
    check(ctByteEq(0x10, 0x00) == 0, "ctByteEq(0x10,0) 仅 bit4 不同")
    // constantTimeEqual
    check(constantTimeEqual([0, 1, 2], [0, 1, 2]) == 1, "cte equal")
    check(constantTimeEqual([0, 1, 2], [0, 1, 3]) == 0, "cte differ last")
    check(constantTimeEqual([0, 0x80, 0], [0, 0, 0]) == 0, "cte differ high bit")
    check(constantTimeEqual([0], [0, 1]) == 0, "cte length mismatch")
    check(constantTimeEqual(Array<Byte>(), Array<Byte>()) == 1, "cte both empty")
    // rotr64 的断言已随 SHA-512 库拆分到 crypto/sha512/src/sha512_test.cj
}

@Test
func testNewPrivateKeyMatchesSeedDerivation(): Unit {
    // 64 字节（seed||pub）形式必须与 seed 推导形式逐字节等价
    for (i in 0..TEST_VECS.size) {
        let v = TEST_VECS[i]
        let seed = hexToBytes(v.seed)
        let msg = hexToBytes(v.msg)
        let priv64 = concatBytes(seed, hexToBytes(v.pubKey))
        if (let Some(a) <- newPrivateKey(priv64)) {
            if (let Some(b) <- newKeyFromSeed(seed)) {
                check(bytesToHex(a.publicKey) == v.pubKey, "vec ${i} newPrivateKey pubkey")
                check(bytesToHex(a.seed) == v.seed, "vec ${i} newPrivateKey seed")
                check(bytesToHex(a.prefix) == bytesToHex(b.prefix), "vec ${i} prefix")
                expectHex("vec ${i} newPrivateKey sig", sign(a, msg), v.sig)
            } else {
                throw IllegalArgumentException("vec ${i} seed derivation failed")
            }
        } else {
            throw IllegalArgumentException("vec ${i} newPrivateKey failed")
        }
    }
    // 长度错误
    if (let Some(_) <- newPrivateKey(Array<Byte>(63, repeat: 0))) {
        throw IllegalArgumentException("newPrivateKey bad length should fail")
    }
}

@Test
func testScalarMultAgainstPythonOracle(): Unit {
    // 期望值由 Python 独立实现（RFC 8032 参考代码，仿射坐标）生成，
    // 与 Go 标准库和本实现互为第三方交叉验证。
    let cases = [
        ("60cb78f4d5ac8dc6ab4e2d5a24b94bf5e95423d1eb2ac204927552d658355d00",
            "6a564aea6ea5c485effd69d0483561e78b51097ac3356a4cefc252993c019f07",
            "402ae78446ff61eec6e11e60a61467ad699d372d2d2d2a345adc03ce972649cb"),
        ("fc62a1a7a04053a22eea7ac2f52539af1838baeab00b57545a7fa81c4c58620e",
            "e6c2defbe53871f09f81c9db97be2d311bc7e560e3271754b93eda2488731609",
            "329311d3dbfe8db9dce05444c9b885e86cee8fccc7e7da837c6511c7f7624b59"),
        ("c56176be20b6e99cd8e2326ffc9ac93d36eab6e1b103e56a9f88caac9cada508",
            "17a7992dac9ac24d2c24a15f6d455958b61dcaecb87489a303d174941235830b",
            "070c4ed18da63a2cc40937cb89fe451d3b2173e17ec272deb7a1893ee293a237"),
        ("ef11bc0dfd4b63e4d191b2376c3d29026cb6cedee32988aa718e52e3913fd607",
            "c92d6d86f2f491bd22c923d8356e0bb8444c3269211b7de6e8a38a1f4ce1dc07",
            "05b2e071912da0738b268da26f1f66e7dbe19dc184108d5caffb323006762ba7")
    ]
    for (i in 0..cases.size) {
        var k = Scalar()
        check(k.setCanonicalBytes(hexToBytes(cases[i][0])), "k canonical")
        var q = Scalar()
        check(q.setCanonicalBytes(hexToBytes(cases[i][1])), "q canonical")
        var Q = Point()
        Q.scalarBaseMult(q)
        var R = Point()
        R.scalarMult(k, Q)
        expectHex("scalarMult vec ${i}", R.bytes(), cases[i][2])
        // 2Q 一致性：变基标量乘与点倍加
        var two = Scalar()
        let b2 = Array<Byte>(32, repeat: 0)
        b2[0] = 2
        two.setCanonicalBytes(b2)
        var twoQ = Point()
        twoQ.scalarMult(two, Q)
        var QQ = Point()
        QQ.add(Q, Q)
        check(twoQ.equal(QQ) == 1, "scalarMult vec ${i}: 2Q != Q+Q")
        // 0·Q = 单位元
        var zero = Scalar()
        var O = Point()
        O.scalarMult(zero, Q)
        check(O.equal(IDENTITY) == 1, "scalarMult vec ${i}: 0Q != identity")
    }
}

@Test
func testVerifyRejections(): Unit {
    let v = TEST_VECS[1]
    let pub = hexToBytes(v.pubKey)
    let msg = hexToBytes(v.msg)
    let sig = hexToBytes(v.sig)
    check(verify(pub, msg, sig), "baseline must verify")

    // 1) S 的高 3 bit 非零（sig[63] & 224）
    let s1 = sliceBytes(sig, 0, 64)
    s1[63] = s1[63] | 0x20
    check(!verify(pub, msg, s1), "sig[63] high bits must be rejected")

    // 2) S 非规范：S + L 仍能放进 32 字节且高 3 bit 为 0，但 >= L 必须拒绝
    let sVal = leBytesToBigInt(sliceBytes(sig, 32, 32))
    let s2 = sliceBytes(sig, 0, 64)
    let sPlusL = bigIntToLE32(sVal + L_BIG)
    for (i in 0..32) {
        s2[32 + i] = sPlusL[i]
    }
    check((s2[63] & 224) == 0, "S+L 构造应保持高 3 bit 为 0")
    check(!verify(pub, msg, s2), "non-canonical S (S+L) must be rejected")

    // 3) 篡改 S 部分（之前只测过篡改 R 的 sig[0]）
    let s3 = sliceBytes(sig, 0, 64)
    s3[32] = s3[32] ^ 1
    check(!verify(pub, msg, s3), "tampered S[0] must be rejected")
    let s4 = sliceBytes(sig, 0, 64)
    s4[63] = s4[63] ^ 1
    check(!verify(pub, msg, s4), "tampered S[31] low bit must be rejected")
    let s5 = sliceBytes(sig, 0, 64)
    s5[47] = s5[47] ^ 0x80
    check(!verify(pub, msg, s5), "tampered S[15] high bit must be rejected")

    // 4) 公钥不在曲线上（y=2 时 (y²-1)/(dy²+1) 非二次剩余）
    check(!verify(hexToBytes("0200000000000000000000000000000000000000000000000000000000000000"), msg, sig),
        "off-curve public key must be rejected")

    // 5) 篡改 R 的其他字节
    let r2 = sliceBytes(sig, 0, 64)
    r2[31] = r2[31] ^ 0x80
    check(!verify(pub, msg, r2), "tampered R[31] sign bit must be rejected")
}

@Test
func testNonCanonicalPublicKeyDecoding(): Unit {
    // 与 Go 一致：y ∈ [p, 2^255) 的非规范编码被接受并归约（比 RFC 8032 §5.1.3 宽松）。
    // 单位元 y=1 的非规范编码 y'=1+p。
    let nonCanon = hexToBytes("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
    var p = Point()
    check(p.setBytes(nonCanon), "non-canonical identity must decode")
    check(p.equal(IDENTITY) == 1, "non-canonical identity must equal identity")
    check(bytesToHex(p.bytes()) == "0100000000000000000000000000000000000000000000000000000000000000",
        "re-encoding must be canonical")
    // 符号位在 x=0 时被忽略（0 与 -0 相同）
    var p2 = Point()
    check(p2.setBytes(hexToBytes("0100000000000000000000000000000000000000000000000000000000000080")),
        "identity with sign bit must decode")
    check(p2.equal(IDENTITY) == 1, "identity with sign bit equals identity")
}

@Test
func testUninitializedPointAndBadInputs(): Unit {
    // 零值 Point 作输入必须抛异常，而非静默产出错误结果。
    // 仓颉不允许把捕获了 var 的 lambda 作为参数传递，故内联 try/catch 计数。
    var thrown: Int64 = 0
    var out = Point()
    let g = GENERATOR
    var k = Scalar()
    check(k.setCanonicalBytes(Array<Byte>(32, repeat: 1)), "scalar setup")
    var e = Element()
    try {
        let _ = Point().bytes()
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        out.add(Point(), g)
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        out.subtract(g, Point())
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        out.negate(Point())
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        let _ = Point().equal(g)
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        out.scalarMult(k, Point())
    } catch (_: IllegalStateException) {
        thrown += 1
    }
    try {
        e.setBytes(Array<Byte>(31, repeat: 0))
    } catch (_: IllegalArgumentException) {
        thrown += 1
    }
    check(thrown == 7, "expected 7 exceptions from uninitialized/bad inputs, got ${thrown}")

    // 但零值 Point 作输出容器是合法的
    out.add(g, g)
    check(out.equal(GENERATOR) == 0, "2G != G")
    // Point.setBytes 长度错误返回 false（不抛）
    var p = Point()
    check(!p.setBytes(Array<Byte>(33, repeat: 0)), "setBytes bad length returns false")
    // Scalar 输入长度错误
    var s = Scalar()
    check(!s.setUniformBytes(Array<Byte>(63, repeat: 0)), "setUniformBytes bad length")
    check(!s.setCanonicalBytes(Array<Byte>(33, repeat: 0)), "setCanonicalBytes bad length")
    check(s.setBytesWithClamping(Array<Byte>(32, repeat: 0)), "clamping accepts 32 bytes")
    // setCanonicalBytes 拒绝 >= L
    check(!s.setCanonicalBytes(bigIntToLE32(L_BIG)), "S = L must be rejected")
    check(s.setCanonicalBytes(bigIntToLE32(L_BIG - BigInt(1))), "S = L-1 must be accepted")
    check(bytesToHex(s.bytes()) == "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "L-1 encoding")
}

@Test
func testConcurrentSignVerify(): Unit {
    // 并发冒烟：基点表已改为不可变急切初始化，多线程同时签名必须全部正确且一致。
    // Ed25519 是确定性的，所有线程对同一 (seed, msg) 的签名必须逐字节相同。
    let seed = hexToBytes(TEST_VECS[0].seed)
    let msg = hexToBytes("636378742d636a20636f6e63757272656e74")
    if (let Some(priv) <- newKeyFromSeed(seed)) {
        let expected = bytesToHex(sign(priv, msg))
        let futs = ArrayList<Future<Array<Byte>>>()
        for (_ in 0..16) {
            futs.add(spawn {
                => sign(priv, msg)
            })
        }
        for (i in 0..futs.size) {
            let sig = futs[i].get()
            check(bytesToHex(sig) == expected, "concurrent sig ${i} mismatch")
            check(verify(priv.publicKey, msg, sig), "concurrent verify ${i} failed")
        }
        // 并发验签（变时双标量乘路径也读基点 NAF 表）
        let vfuts = ArrayList<Future<Bool>>()
        let pub = priv.publicKey
        let sig = hexToBytes(expected)
        for (_ in 0..16) {
            vfuts.add(spawn {
                => verify(pub, msg, sig)
            })
        }
        for (i in 0..vfuts.size) {
            check(vfuts[i].get(), "concurrent verify-only ${i} failed")
        }
    } else {
        throw IllegalArgumentException("keygen failed")
    }
}

@Test
func testMul64AddMulCarryEdges(): Unit {
    // 期望值用 BigInt 独立计算，覆盖最长进位链、32 位分块边界、单 bit、随机值。
    // addMul 丢弃 bit128 的最终进位（与 Go bits.Add64 的用法一致），期望值相应取模。
    let M64 = BigInt(1) << 64
    let MASK64 = M64 - BigInt(1)
    let pairs: Array<(UInt64, UInt64)> = [
        (0, 0),
        (1, 1),
        (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
        (0xFFFFFFFF, 0xFFFFFFFF),
        (0x100000000, 0x100000000),
        (0xFFFFFFFF, 0x100000001),
        (0x8000000000000000, 2),
        (0x4000000000000000, 0x4000000000000000),
        (0x0123456789ABCDEF, 0xFEDCBA9876543210),
        (0xDEADBEEFCAFEBABE, 0x1234567890ABCDEF),
        (0x00000000FFFFFFFF, 0x0000000100000000),
        (0xFFFFFFFFFFFFFFFF, 1)
    ]
    let v = U128(0x0123456789ABCDEF, 0xFEDCBA9876543210)
    let vBig = (BigInt(v.hi) << 64) + BigInt(v.lo)
    for (i in 0..pairs.size) {
        let (a, b) = pairs[i]
        let prod = BigInt(a) * BigInt(b)
        let r = mul64(a, b)
        check(BigInt(r.lo) == (prod & MASK64), "mul64 lo vec ${i}")
        check(BigInt(r.hi) == ((prod >> 64) & MASK64), "mul64 hi vec ${i}")
        let s = addMul(v, a, b)
        let want = vBig + prod
        check(BigInt(s.lo) == (want & MASK64), "addMul lo vec ${i}")
        check(BigInt(s.hi) == ((want >> 64) & MASK64), "addMul hi vec ${i}")
    }
    // mul51: lo + hi·2^51 = a·b
    let (lo51, hi51) = mul51(0xFFFFFFFFFFFFF, 0xFFFFFFFF)
    let p51 = BigInt(0xFFFFFFFFFFFFF) * BigInt(0xFFFFFFFF)
    check(BigInt(lo51) == (p51 & ((BigInt(1) << 51) - BigInt(1))), "mul51 lo")
    check(BigInt(hi51) == (p51 >> 51), "mul51 hi")
}

@Test
func testPrivateKeyDestroy(): Unit {
    // destroy 后数组必须全零；经值拷贝的副本调用同样生效（共享同一数组引用）
    let seed = hexToBytes(TEST_VECS[0].seed)
    if (let Some(priv) <- newKeyFromSeed(seed)) {
        var a = priv
        var b = priv
        let allZero = bytesToHex(Array<Byte>(32, repeat: 0))
        a.destroy()
        check(bytesToHex(a.seed) == allZero, "a.seed not wiped")
        check(bytesToHex(a.prefix) == allZero, "a.prefix not wiped")
        check(bytesToHex(a.publicKey) == allZero, "a.publicKey not wiped")
        // b 持有同一数组引用，应随之清零
        check(bytesToHex(b.seed) == allZero, "b.seed (shared array) not wiped")
        check(bytesToHex(b.prefix) == allZero, "b.prefix (shared array) not wiped")
    } else {
        throw IllegalArgumentException("keygen failed")
    }
}

// ---- BEGIN generated: scalar tests ----
// Scalar 层：fiat-crypto 恒定时间实现。向量由 tools/gen_scalar_tests.py 生成
// （L = 2^252 + 27742317777372353535851937790883648493，期望值全部由 Python 大数运算产生）。

@Test
func testScalarUniformBytesModL(): Unit {
    // setUniformBytes(x) 必须等于 x mod L（覆盖 0、全 1、随机、仅 bit255）
    let cases: Array<(String, String)> = [
        ("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903"),
        ("42983aabab638fa14ac05b72c669743811952c6cc4aef5a180942ac4c79936bda313ef511c0b1be77181dc311ffaf200ca6c4ceb1a35c334a364391678bf9758",
            "1f906d520428b42c74c20931ed513a00a6299ae4f99bfc9d5764667b9607c40e"),
        ("789c2c0f64f973a88def4db4fb38bc0dadcf3b0299020bb8114f1d5054dfd4d606ab7c947cbd020c1ca834509cb992a75635edf597c7f787d9c6f7e3e059bd8d",
            "d95d3eb476bfcfe32dc0391df8c71721c56b6bd88dbec4a1318d60f7bf8cd200"),
        ("bee0d965906cbe85b3b546b460294f0036dd6f3da3f67e30107b380609b942c1513800527a405fd291c91a3b6ef025e124c6b6f7df636b4720880e835334aef0",
            "e090b171a175b0a23225370b4dada2178d0bb7dd3a0acd9bfd7f1e0323697f00"),
        ("4d6d4677ee8a33414b91b07fd5034446386aad3ecc4f3a7889246a87d506f1e442d6c89d74c2e889498380e9068ff721c61a039838c404def781cdeb4f4979ad",
            "b46f5fac180d4b6ce7e2f3884a3853d3fd3b447b0d7cd4b6478b0808d7c50606"),
        ("67cd190fe54ddf0c248da5b1dccfcff0e38ca133879d6f09f981841714933347355c2249010b9dad2535398796bf1349bbde935a722a79f9b738546e098fcc6f",
            "ed73ee3a6b5b1591608bcfba7819485603f96baccdf2cacd3ec994d82ee9a606"),
        ("9f14dcd8b864f501aa95868c9d8e5a86c6553757df458a1d205eb82fe91ce5ff0000000000000000000000000000000000000000000000000000000000000000",
            "bca974662d96e1d81a65040092ea494dc5553757df458a1d205eb82fe91ce50f")
    ]
    check(cases.size == 8, "uniform vector count")
    for (i in 0..cases.size) {
        var s = Scalar()
        check(s.setUniformBytes(hexToBytes(cases[i][0])), "setUniformBytes vec ${i}")
        expectHex("setUniformBytes vec ${i}", s.bytes(), cases[i][1])
        // 长度错误返回 false 且不改变已有值
        let before = bytesToHex(s.bytes())
        check(!s.setUniformBytes(Array<Byte>(63, repeat: 0)), "bad length must return false")
        check(bytesToHex(s.bytes()) == before, "bad length must not modify")
    }
}

@Test
func testScalarCanonicalBytes(): Unit {
    let cases: Array<(String, Bool)> = [
        ("0000000000000000000000000000000000000000000000000000000000000000", true),
        ("0100000000000000000000000000000000000000000000000000000000000000", true),
        ("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", true),
        ("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", false),
        ("eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", false),
        ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", false),
        ("040eba40c9e9998b11bce2210fdc9b0ee87c2107060c4e7c2435919d41d7f90f", true),
        ("d1bb0e73512104015ec5743295ea8a5f31d4c8c1309ce93cd86ffc422d6cc603", true),
        ("b051f169e6a014a5b420fa2ab62b1ce84af84c416d7156e340db357898ddcb0c", true),
        ("6cb301bba721fa51d0d0c5d881055e273a8adb93e5d2765e2d8645e21e1df70f", true)
    ]
    check(cases.size == 10, "canonical vector count")
    for (i in 0..cases.size) {
        var s = Scalar()
        let ok = s.setCanonicalBytes(hexToBytes(cases[i][0]))
        check(ok == cases[i][1], "setCanonicalBytes vec ${i}: got ${ok}, want ${cases[i][1]}")
        if (cases[i][1]) {
            expectHex("canonical roundtrip vec ${i}", s.bytes(), cases[i][0])
        }
    }
    // 被拒绝时不得改变已有值
    var s = scalarFromHex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
    check(!s.setCanonicalBytes(hexToBytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")),
        "L must be rejected")
    expectHex("rejected set must not modify", s.bytes(),
        "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
    check(!s.setCanonicalBytes(Array<Byte>(31, repeat: 0)), "bad length must be rejected")
}

@Test
func testScalarArithmeticModL(): Unit {
    // multiplyAdd / add / subtract / negate 全部与 Python 大数结果一致
    let cases: Array<(String, String, String, String)> = [
        ("0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000"),
        ("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        ("0200000000000000000000000000000000000000000000000000000000000000",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ead3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        ("91111a42a1ee8d9a43b40183c86fdedbf149737b004a83260505cdffd6d6f203",
            "1b855c2e23557b61d2b1069ad931b3e145b2d15572def72e16e3fea2c6a26502",
            "739910d4daba81615583588c3bacae2e477a6ffce7ffd71c8d201d42cd231c09",
            "84e21d98d2bcd488b09fd043f87c5a50e7c1a7a23e74b133545bfb0f8f209000"),
        ("b213bad21e00ca5150b517adb3443b01b177a2892f4700a0b9781739d562600e",
            "3e9932eca28c26cc7e8948cff3f581136f606511a1ab22a435a3fd861d93b707",
            "51fbff7cf71d23bbe8e2c2f5ff84f74422f4f40ae2fef5bc817f6ba687903903",
            "c51d4f332fc28b9978e0161bc7889928f99833998296d1bf9c7deb07eeeee30d"),
        ("d78ee4791e3076393cfe42838cddf473194928878010a9aa7c38cff2ff573504",
            "cfaa6b8278e34c8909dc7dc5b43d9cb7497641b7e34bba4f69fd66f8437b3400",
            "e48877620cb49cb8b8e23bec06b7b153abaaaf3739f6d4989ca74342af17cf0b",
            "c6f0a8bd64a4e47a97261f2ef2b5235f1ce0619ae1ecc895998c45bef8eebb09"),
        ("e28ab7a04b7fa6b0f571a0ede40a96cbabd164812e68ad163d32594cdcd46600",
            "ba5783fb8376a660fa3db7029b067b04ba4ce32aa14094ac1b2b2545497f080a",
            "28c0ebd0ef4d64bbe1aa93d2d7da5d53637d4d60cd61e495c8fa07fc8a3ba009",
            "ae5ce3629b92a5510b1e781ed9fa33b6ea4e0785f6d39f45ded9c2ebe87da60d"),
        ("50d39f0c3b8c4df323f05b488a629dcf34b2aa2b53f93e5971b251916effec0b",
            "9563864e1d5559d0064795724d47a6b90c5e3d823b800418533afd10b4ccfe0b",
            "55493acb4e5a6f53295bcf6c00953c05d6f44491d2e76aa43d1d984b7bd99008",
            "dc570236144d6dada3a5a5eeb497357a92568555509150e2af8756327cf5f206")
    ]
    let ads: Array<(String, String, String, String)> = [
        ("0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "ebd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "0000000000000000000000000000000000000000000000000000000000000000"),
        ("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ead3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        ("0200000000000000000000000000000000000000000000000000000000000000",
            "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0300000000000000000000000000000000000000000000000000000000000000"),
        ("91111a42a1ee8d9a43b40183c86fdedbf149737b004a83260505cdffd6d6f203",
            "1b855c2e23557b61d2b1069ad931b3e145b2d15572def72e16e3fea2c6a26502",
            "ac967670c44309fc1566081da2a191bd37fc44d172287b551be8cba29d795806",
            "768cbd137e9912397102fbe8ee3d2bfaab97a1258e6b8bf7ee21ce5c10348d01"),
        ("b213bad21e00ca5150b517adb3443b01b177a2892f4700a0b9781739d562600e",
            "3e9932eca28c26cc7e8948cff3f581136f606511a1ab22a435a3fd861d93b707",
            "03d9f661a729dec5f8a168d9c840deff1fd8079bd0f22244ef1b15c0f2f51706",
            "747a87e67b73a385d12bcfddbf4eb9ed41173d788e9bddfb83d519b2b7cfa806"),
        ("d78ee4791e3076393cfe42838cddf473194928878010a9aa7c38cff2ff573504",
            "cfaa6b8278e34c8909dc7dc5b43d9cb7497641b7e34bba4f69fd66f8437b3400",
            "a63950fc9613c3c245dac048411b912b63bf693e645c63fae53536eb43d36904",
            "08e478f7a54c29b03222c5bdd79f58bccfd2e6cf9cc4ee5a133b68fabbdc0004"),
        ("e28ab7a04b7fa6b0f571a0ede40a96cbabd164812e68ad163d32594cdcd46600",
            "ba5783fb8376a660fa3db7029b067b04ba4ce32aa14094ac1b2b2545497f080a",
            "9ce23a9ccff54c11f0af57f07f1111d0651e48accfa841c3585d7e9125546f0a",
            "15072a02e26b12a8d1d0e08d28fef9dbf18481568d27196a2107340793555e06"),
        ("50d39f0c3b8c4df323f05b488a629dcf34b2aa2b53f93e5971b251916effec0b",
            "9563864e1d5559d0064795724d47a6b90c5e3d823b800418533afd10b4ccfe0b",
            "f86230fe3d7e946b549af917f9af64744110e8ad8e794371c4ec4ea222cceb07",
            "a8430f1b389a067bf345be781b15d62a28546da917793a411e785480ba32ee0f")
    ]
    check(cases.size == 10 && ads.size == 10, "arithmetic vector count")
    for (i in 0..cases.size) {
        let x = scalarFromHex(cases[i][0])
        let y = scalarFromHex(cases[i][1])
        let z = scalarFromHex(cases[i][2])
        var p = Scalar()
        p.multiplyAdd(x, y, z)
        expectHex("multiplyAdd vec ${i}", p.bytes(), cases[i][3])
        var a = Scalar()
        a.add(x, y)
        expectHex("add vec ${i}", a.bytes(), ads[i][2])
        var d = Scalar()
        d.subtract(x, y)
        expectHex("subtract vec ${i}", d.bytes(), ads[i][3])
        var n = Scalar()
        n.negate(x)
        var xn = Scalar()
        xn.add(x, n)
        expectHex("x + (-x) vec ${i}", xn.bytes(), "0000000000000000000000000000000000000000000000000000000000000000")
        var m = Scalar()
        m.multiply(x, y)
        var ma = Scalar()
        ma.add(m, z)
        expectHex("multiply+add == multiplyAdd vec ${i}", ma.bytes(), cases[i][3])
        check(p.equal(p.copyOf()) == 1, "equal self vec ${i}")
        let wantZero = if (cases[i][3] == "0000000000000000000000000000000000000000000000000000000000000000") {
            1
        } else {
            0
        }
        check(p.equal(Scalar()) == wantZero, "equal zero vec ${i}")
    }
    check(
        scalarFromHex("e28ab7a04b7fa6b0f571a0ede40a96cbabd164812e68ad163d32594cdcd46600").equal(
            scalarFromHex("ba5783fb8376a660fa3db7029b067b04ba4ce32aa14094ac1b2b2545497f080a")) == 0, "distinct != equal")
    check(
        scalarFromHex("cfaa6b8278e34c8909dc7dc5b43d9cb7497641b7e34bba4f69fd66f8437b3400").equal(
            scalarFromHex("cfaa6b8278e34c8909dc7dc5b43d9cb7497641b7e34bba4f69fd66f8437b3400")) == 1, "same == equal")
    var c = Scalar()
    c.set(scalarFromHex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"))
    expectHex("set copies", c.bytes(), "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
}

@Test
func testScalarClamping(): Unit {
    // clamp 后取模：期望值为 clamp(x) mod L（Python 计算）
    let cases: Array<(String, String)> = [
        ("a8e4c3f24b00c9c80f4022d1cdfc3f21c77b68e4ebe4f84cba537c5b32497a50",
            "07c1f621c8106d10e02f4ca2741be5b8c67b68e4ebe4f84cba537c5b32497a00"),
        ("e8be98708b54be59a4ed5bbe312dc19c1eeadeed406a1747d53774a53bebe17d",
            "6df3dfe5d29e3df1c7a396491b58a80a1eeadeed406a1747d53774a53bebe10d"),
        ("b80f4fa5e87d9c95628a7f15c474f36858f05bbdfdede1398de335d84954ce68",
            "2a188c774a2b2e855cddb1438c99b9eb57f05bbdfdede1398de335d84954ce08"),
        ("307d547f898b58d2b4a657721ace85def820b436ef88f73b539f82ee66b7dd49",
            "7c2d7d0b20ff0e725b3379e69fe6098bf820b436ef88f73b539f82ee66b7dd09")
    ]
    check(cases.size == 4, "clamping vector count")
    for (i in 0..cases.size) {
        var s = Scalar()
        check(s.setBytesWithClamping(hexToBytes(cases[i][0])), "clamping accepts 32 bytes")
        expectHex("clamping vec ${i}", s.bytes(), cases[i][1])
    }
    var s = Scalar()
    check(!s.setBytesWithClamping(Array<Byte>(31, repeat: 0)), "clamping bad length")
}

@Test
func testSc64PrimitivesAgainstBigInt(): Unit {
    // scMul64 / scAdd64 / scSub64 与 Go bits.Mul64/Add64/Sub64 语义一致（BigInt 独立计算）。
    // 减法期望不依赖 BigInt 对负数的移位/位运算语义（文档未定义），借位用比较求得。
    let M = BigInt(1) << 64
    let MASK = M - BigInt(1)
    let cases: Array<(UInt64, UInt64, UInt64)> = [
        (0x0000000000000000u64, 0x0000000000000000u64, 0x0000000000000000u64),
        (0xffffffffffffffffu64, 0xffffffffffffffffu64, 0x0000000000000001u64),
        (0x0000000000000000u64, 0x0000000000000001u64, 0x0000000000000000u64),
        (0xffffffffffffffffu64, 0x0000000000000000u64, 0x0000000000000001u64),
        (0xffffffffffffffffu64, 0x0000000000000001u64, 0x0000000000000001u64),
        (0x0000000000000001u64, 0xffffffffffffffffu64, 0x0000000000000001u64),
        (0x0000000100000000u64, 0x00000000ffffffffu64, 0x0000000000000001u64),
        (0x00000000ffffffffu64, 0x0000000100000000u64, 0x0000000000000000u64),
        (0x0000000000000000u64, 0x0000000000000000u64, 0x0000000000000001u64),
        (0xffffffffffffffffu64, 0xffffffffffffffffu64, 0x0000000000000000u64),
        (0xacd6e59a720fc96fu64, 0xc1e26dddd6371f92u64, 0x0000000000000001u64),
        (0x84e439911fb4768du64, 0x0515df436724ae31u64, 0x0000000000000001u64),
        (0x1ea31bbcc2e8547bu64, 0x0ead453f5c5af82au64, 0x0000000000000001u64),
        (0xf5974c2bca5966ccu64, 0xe2f71c16098b8056u64, 0x0000000000000001u64)
    ]
    check(cases.size == 14, "sc64 vector count")
    for (i in 0..cases.size) {
        let (a, b, c) = cases[i]
        let A = BigInt(a)
        let B = BigInt(b)
        let C = BigInt(c)
        let (hi, lo) = scMul64(a, b)
        let prod = A * B
        check(BigInt(lo) == (prod & MASK) && BigInt(hi) == (prod >> 64), "scMul64 vec ${i}")
        let (sum, carry) = scAdd64(a, b, c)
        let s = A + B + C
        check(BigInt(sum) == (s & MASK) && BigInt(carry) == (s >> 64), "scAdd64 vec ${i}")
        let (diff, borrow) = scSub64(a, b, c)
        let d = A - B - C
        let wantDiff = if (d < BigInt(0)) {
            d + M
        } else {
            d
        }
        let wantBorrow = if (A >= B + C) {
            BigInt(0)
        } else {
            BigInt(1)
        }
        check(BigInt(diff) == wantDiff && BigInt(borrow) == wantBorrow, "scSub64 vec ${i}")
    }
    // cmovznz：z=0 取 a，z=1 取 b
    let zero: UInt64 = 0
    let oneU: UInt64 = 1
    let a1: UInt64 = 0x1234
    let b1: UInt64 = 0x5678
    let maxU: UInt64 = 0xffffffffffffffffu64
    check(fiatScalarCmovznzU64(zero, a1, b1) == a1, "cmov z=0")
    check(fiatScalarCmovznzU64(oneU, a1, b1) == b1, "cmov z=1")
    check(fiatScalarCmovznzU64(zero, maxU, zero) == maxU && fiatScalarCmovznzU64(oneU, maxU, zero) == zero,
        "cmov extremes")
}
// ---- END generated: scalar tests ----
