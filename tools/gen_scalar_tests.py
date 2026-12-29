#!/usr/bin/env python3
"""
生成 Scalar 层（fiat-crypto 恒定时间实现）的回归测试，并以脚本方式写入测试文件——
所有向量与常量由 Python 大数运算产生，不手抄。

幂等：重复运行会先剥掉上一次生成的两个标记块再重新插入。

用法：python3 tools/gen_scalar_tests.py <测试文件路径>
"""
import random
import sys

L = 2**252 + 27742317777372353535851937790883648493
M64 = (1 << 64) - 1
random.seed(0xF1A7)

HB = "// ---- BEGIN generated: scalar test helpers ----"
HE = "// ---- END generated: scalar test helpers ----"
TB = "// ---- BEGIN generated: scalar tests ----"
TE = "// ---- END generated: scalar tests ----"
ANCHOR = "// ==================== 以下为安全审计后补充的回归测试 ===================="
CHECK_DEF = "func check(cond: Bool, msg: String): Unit {"


def le(n: int, width: int = 32) -> str:
    return n.to_bytes(width, "little").hex()


def rnd(n_bytes: int) -> str:
    return random.randbytes(n_bytes).hex()


# ---------- 向量（全部由 Python 大数运算产生）----------
uniform = ["00" * 64, "ff" * 64] + [rnd(64) for _ in range(5)] + [rnd(31) + "ff" + "00" * 32]
uniform_vec = [(h, le(int.from_bytes(bytes.fromhex(h), "little") % L)) for h in uniform]

canonical = [
    (le(0), True), (le(1), True), (le(L - 1), True), (le(L), False), (le(L + 1), False),
    ("ff" * 32, False),
] + [(le(v), True) for v in (random.randrange(1, L) for _ in range(4))]

triples = [(0, 0, 0), (1, 1, 0), (L - 1, L - 1, L - 1), (L - 1, 2, 1), (2, L - 1, L - 1)]
triples += [(random.randrange(L), random.randrange(L), random.randrange(L)) for _ in range(5)]
muladd_vec = [(le(x), le(y), le(z), le((x * y + z) % L)) for x, y, z in triples]
addsub_vec = [(le(x), le(y), le((x + y) % L), le((x - y) % L)) for x, y, _ in triples]

clamp_vec = []
for _ in range(4):
    h = bytearray(random.randbytes(32))
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    clamp_vec.append((bytes(h).hex(), le(int.from_bytes(h, "little") % L)))

u64 = lambda: random.randrange(1 << 64)
words = [(0, 0, 0), (M64, M64, 1), (0, 1, 0), (M64, 0, 1), (M64, 1, 1), (1, M64, 1),
         (1 << 32, (1 << 32) - 1, 1), ((1 << 32) - 1, 1 << 32, 0), (0, 0, 1), (M64, M64, 0)]
words += [(u64(), u64(), 1) for _ in range(4)]

eq1, eq2 = random.sample(triples[5:], 2)


def one(h):
    if isinstance(h, bool):
        return "true" if h else "false"
    return f'"{h}"'


def arr_hex(pairs):
    # 每个元组必须自带括号：否则 [a, b,\n c, d] 会被解析成一个大元组，
    # 没有类型标注时也能编译通过，但 size == 1，其余向量被静默跳过。
    return ",\n            ".join("(" + ", ".join(one(h) for h in p) + ")" for p in pairs)


def u64x(v: int) -> str:
    # 仓颉整数字面量默认推断为 Int64，超出范围必须带 u64 后缀
    return f"0x{v:016x}u64"


# ---------- 测试代码模板 ----------
HELPERS = f'''
{HB}
// 测试辅助：构造边界向量用 BigInt（L_BIG 由 Python 精确生成，不手抄）。BigInt 只出现在测试里，
// 生产代码的 Scalar 不依赖它。

let L_BIG: BigInt = BigInt.parse("{L}")

func leBytesToBigInt(x: Array<Byte>): BigInt {{
    var v = BigInt(0)
    for (i in 0..x.size) {{
        v = v + (BigInt(Int64(x[i])) << (i * 8))
    }}
    return v
}}

func bigIntToLE32(n: BigInt): Array<Byte> {{
    let out = Array<Byte>(32, repeat: 0)
    let be = n.toBytes()
    check(be.size <= 32, "bigIntToLE32: value does not fit in 32 bytes")
    for (i in 0..be.size) {{
        out[i] = be[be.size - 1 - i]
    }}
    return out
}}

// 从 32 字节 LE 十六进制构造规范标量。

func scalarFromHex(h: String): Scalar {{
    var s = Scalar()
    check(s.setCanonicalBytes(hexToBytes(h)), "scalarFromHex: non-canonical ${{h}}")
    return s
}}
{HE}
'''

TESTS = f'''
{TB}
// cjlint-ignore -start !G.OTH.02 本块全部为公开测试向量（RFC 8032 / Go oracle / 程序生成），非敏感信息
// Scalar 层：fiat-crypto 恒定时间实现。向量由 tools/gen_scalar_tests.py 生成
// （L = 2^252 + 27742317777372353535851937790883648493，期望值全部由 Python 大数运算产生）。

@Test
func testScalarUniformBytesModL(): Unit {{
    // setUniformBytes(x) 必须等于 x mod L（覆盖 0、全 1、随机、仅 bit255）
    let cases: Array<(String, String)> = [
            {arr_hex(uniform_vec)}
    ]
    check(cases.size == {len(uniform_vec)}, "uniform vector count")
    for (i in 0..cases.size) {{
        var s = Scalar()
        check(s.setUniformBytes(hexToBytes(cases[i][0])), "setUniformBytes vec ${{i}}")
        expectHex("setUniformBytes vec ${{i}}", s.bytes(), cases[i][1])
        // 长度错误返回 false 且不改变已有值
        let before = bytesToHex(s.bytes())
        check(!s.setUniformBytes(Array<Byte>(63, repeat: 0)), "bad length must return false")
        check(bytesToHex(s.bytes()) == before, "bad length must not modify")
    }}
}}

@Test
func testScalarCanonicalBytes(): Unit {{
    let cases: Array<(String, Bool)> = [
            {arr_hex(canonical)}
    ]
    check(cases.size == {len(canonical)}, "canonical vector count")
    for (i in 0..cases.size) {{
        var s = Scalar()
        let ok = s.setCanonicalBytes(hexToBytes(cases[i][0]))
        check(ok == cases[i][1], "setCanonicalBytes vec ${{i}}: got ${{ok}}, want ${{cases[i][1]}}")
        if (cases[i][1]) {{
            expectHex("canonical roundtrip vec ${{i}}", s.bytes(), cases[i][0])
        }}
    }}
    // 被拒绝时不得改变已有值
    var s = scalarFromHex("{le(L - 1)}")
    check(!s.setCanonicalBytes(hexToBytes("{le(L)}")), "L must be rejected")
    expectHex("rejected set must not modify", s.bytes(), "{le(L - 1)}")
    check(!s.setCanonicalBytes(Array<Byte>(31, repeat: 0)), "bad length must be rejected")
}}

@Test
func testScalarArithmeticModL(): Unit {{
    // multiplyAdd / add / subtract / negate 全部与 Python 大数结果一致
    let cases: Array<(String, String, String, String)> = [
            {arr_hex(muladd_vec)}
    ]
    let ads: Array<(String, String, String, String)> = [
            {arr_hex(addsub_vec)}
    ]
    check(cases.size == {len(muladd_vec)} && ads.size == {len(addsub_vec)}, "arithmetic vector count")
    for (i in 0..cases.size) {{
        let x = scalarFromHex(cases[i][0])
        let y = scalarFromHex(cases[i][1])
        let z = scalarFromHex(cases[i][2])
        var p = Scalar()
        p.multiplyAdd(x, y, z)
        expectHex("multiplyAdd vec ${{i}}", p.bytes(), cases[i][3])
        var a = Scalar()
        a.add(x, y)
        expectHex("add vec ${{i}}", a.bytes(), ads[i][2])
        var d = Scalar()
        d.subtract(x, y)
        expectHex("subtract vec ${{i}}", d.bytes(), ads[i][3])
        var n = Scalar()
        n.negate(x)
        var xn = Scalar()
        xn.add(x, n)
        expectHex("x + (-x) vec ${{i}}", xn.bytes(), "{le(0)}")
        var m = Scalar()
        m.multiply(x, y)
        var ma = Scalar()
        ma.add(m, z)
        expectHex("multiply+add == multiplyAdd vec ${{i}}", ma.bytes(), cases[i][3])
        check(p.equal(p.copyOf()) == 1, "equal self vec ${{i}}")
        let wantZero = if (cases[i][3] == "{le(0)}") {{
            1
        }} else {{
            0
        }}
        check(p.equal(Scalar()) == wantZero, "equal zero vec ${{i}}")
    }}
    check(scalarFromHex("{le(eq1[0])}").equal(scalarFromHex("{le(eq1[1])}")) == 0, "distinct != equal")
    check(scalarFromHex("{le(eq2[1])}").equal(scalarFromHex("{le(eq2[1])}")) == 1, "same == equal")
    var c = Scalar()
    c.set(scalarFromHex("{le(L - 1)}"))
    expectHex("set copies", c.bytes(), "{le(L - 1)}")
}}

@Test
func testScalarClamping(): Unit {{
    // clamp 后取模：期望值为 clamp(x) mod L（Python 计算）
    let cases: Array<(String, String)> = [
            {arr_hex(clamp_vec)}
    ]
    check(cases.size == {len(clamp_vec)}, "clamping vector count")
    for (i in 0..cases.size) {{
        var s = Scalar()
        check(s.setBytesWithClamping(hexToBytes(cases[i][0])), "clamping accepts 32 bytes")
        expectHex("clamping vec ${{i}}", s.bytes(), cases[i][1])
    }}
    var s = Scalar()
    check(!s.setBytesWithClamping(Array<Byte>(31, repeat: 0)), "clamping bad length")
}}

@Test
func testSc64PrimitivesAgainstBigInt(): Unit {{
    // scMul64 / scAdd64 / scSub64 与 Go bits.Mul64/Add64/Sub64 语义一致（BigInt 独立计算）。
    // 减法期望不依赖 BigInt 对负数的移位/位运算语义（文档未定义），借位用比较求得。
    let M = BigInt(1) << 64
    let MASK = M - BigInt(1)
    let cases: Array<(UInt64, UInt64, UInt64)> = [
            {", ".join(f"({u64x(a)}, {u64x(b)}, {u64x(c)})" for a, b, c in words)}
    ]
    check(cases.size == {len(words)}, "sc64 vector count")
    for (i in 0..cases.size) {{
        let (a, b, c) = cases[i]
        let A = BigInt(a)
        let B = BigInt(b)
        let C = BigInt(c)
        let (hi, lo) = scMul64(a, b)
        let prod = A * B
        check(BigInt(lo) == (prod & MASK) && BigInt(hi) == (prod >> 64), "scMul64 vec ${{i}}")
        let (sum, carry) = scAdd64(a, b, c)
        let s = A + B + C
        check(BigInt(sum) == (s & MASK) && BigInt(carry) == (s >> 64), "scAdd64 vec ${{i}}")
        let (diff, borrow) = scSub64(a, b, c)
        let d = A - B - C
        let wantDiff = if (d < BigInt(0)) {{
            d + M
        }} else {{
            d
        }}
        let wantBorrow = if (A >= B + C) {{
            BigInt(0)
        }} else {{
            BigInt(1)
        }}
        check(BigInt(diff) == wantDiff && BigInt(borrow) == wantBorrow, "scSub64 vec ${{i}}")
    }}
    // cmovznz：z=0 取 a，z=1 取 b
    let zero: UInt64 = 0
    let oneU: UInt64 = 1
    let a1: UInt64 = 0x1234
    let b1: UInt64 = 0x5678
    let maxU: UInt64 = {u64x(M64)}
    check(fiatScalarCmovznzU64(zero, a1, b1) == a1, "cmov z=0")
    check(fiatScalarCmovznzU64(oneU, a1, b1) == b1, "cmov z=1")
    check(fiatScalarCmovznzU64(zero, maxU, zero) == maxU && fiatScalarCmovznzU64(oneU, maxU, zero) == zero, "cmov extremes")
}}
// cjlint-ignore -end 结束屏蔽
{TE}
'''


def strip_generated(src: str) -> str:
    for b, e in ((HB, HE), (TB, TE)):
        while b in src:
            i0 = src.index(b)
            j0 = src.index(e, i0) + len(e)
            src = src[:i0].rstrip(" ") + src[j0:].lstrip("\n")
            src = src.replace("\n\n\n", "\n\n")
    return src


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    path = sys.argv[1]
    src = strip_generated(open(path).read())
    if "testScalarUniformBytesModL" in src or "func scalarFromHex" in src or "func leBytesToBigInt" in src:
        raise SystemExit("test file contains un-marked scalar test code; refusing to duplicate")
    if src.count(ANCHOR) != 1:
        raise SystemExit("anchor not found exactly once")
    # 辅助定义放在 check() 的函数级闭括号之后、首个使用它的测试之前
    i0 = src.index(ANCHOR)
    start = src.index(CHECK_DEF, i0)
    j0 = src.index("\n}\n", start) + 3
    src = src[:j0] + HELPERS.lstrip("\n") + "\n" + src[j0:]
    src = src.rstrip("\n") + "\n" + TESTS
    open(path, "w").write(src)
    n = len(uniform_vec) + len(canonical) + len(muladd_vec) + len(words)
    print(f"inserted helpers + {n} vectors into {path}")


if __name__ == "__main__":
    main()
