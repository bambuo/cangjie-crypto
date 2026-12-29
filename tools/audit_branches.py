#!/usr/bin/env python3
"""
反汇编复查：统计 cangjie_crypto 包内每个函数的条件分支与调用目标，用于确认恒定时间代码路径
不存在依赖秘密数据的分支。

规则（与 src/field.cj、src/scalar.cj 文件头的复查方法一致）：
  * 每个函数按"下一个任意符号的地址"截取，不会把编译器生成的辅助函数算进来；
  * 条件分支正则必须包含 ARM64 无符号分支 b.lo/b.hs/b.hi/b.ls（以及 b.mi/b.pl、cbz/cbnz/tbz/tbnz、bc.cond）；
  * 函数开头 `cmp sp, xN` + `b.xx` 是栈探测，与数据无关，排除；
  * 同时列出每个函数的 bl 调用目标，便于检查某条路径是否调用了不该调用的函数（如 BigInt）。

用法：
  python3 -I tools/audit_branches.py <二进制路径> [--filter 正则] [--calls 正则] [--quiet]
    --filter  只显示名字匹配的函数，并逐条打印其条件分支及前两条指令
    --calls  报告调用目标名字匹配该正则的函数（例如 "BigInt"）
    --quiet  只打印汇总
退出码：--filter/--calls 命中"有数据相关分支或调用"的函数时为 1，否则为 0。
"""
import os
import re
import subprocess
import sys

LLVM_OBJDUMP = os.environ.get(
    "LLVM_OBJDUMP",
    "/Users/biuware/Library/Cangjie/1.2.1/third_party/llvm/bin/llvm-objdump",
)

COND = re.compile(r"^(b\.(eq|ne|lt|gt|le|ge|lo|hs|hi|ls|mi|pl)|cbz|cbnz|tbz|tbnz|bc\.cond)\b")
PROBE = re.compile(r"^cmp\s+sp,")
INSN = re.compile(r"^\s*([0-9a-f]+):\s+[0-9a-f]+\s+(.*)$")


def demangle_short(name: str) -> str:
    """按仓颉 mangling（__CN<包名长>包名<函数名长>函数名）剥出函数名，
    不绑定具体包名，跨模块（cangjie_ed25519 / cangjie_sha512 / ...）通用。"""
    name = name.strip("<>").split("+")[0]
    m = re.match(r"^__CN(\d+)", name)
    if m:
        i = m.end()
        i += int(m.group(1))
        m2 = re.match(r"\d+", name[i:])
        if m2:
            i += m2.end()
            return name[i:]
    return name


def load_symbols(binary: str) -> list[tuple[int, str, str]]:
    out = subprocess.run(["nm", "-n", binary], capture_output=True, text=True, check=True).stdout
    syms = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[2].startswith(".L"):
            continue
        syms.append((int(parts[0], 16), parts[1], " ".join(parts[2:])))
    return sorted(syms)


def load_asm(binary: str) -> dict[int, str]:
    text = subprocess.run([LLVM_OBJDUMP, "-d", binary], capture_output=True, text=True, check=True).stdout
    asm = {}
    for line in text.splitlines():
        m = INSN.match(line)
        if m:
            asm[int(m.group(1), 16)] = m.group(2).strip()
    return asm


def main() -> int:
    args = sys.argv[1:]
    if not args or args[0].startswith("--"):
        print(__doc__)
        return 2
    binary = args[0]
    flt = re.compile(args[args.index("--filter") + 1]) if "--filter" in args else None
    calls = re.compile(args[args.index("--calls") + 1]) if "--calls" in args else None
    quiet = "--quiet" in args

    syms = load_symbols(binary)
    asm = load_asm(binary)
    addrs = sorted(asm)
    # 每个地址只保留一次，用于确定函数结束地址
    sym_addrs = sorted({a for a, _, _ in syms})
    cj = [(a, n) for a, t, n in syms if "cangjie_" in n and t in "tT"]

    print(f"binary: {binary}")
    print(f"{'function':<44} {'insns':>6} {'cond':>5}  bl-targets")
    print("-" * 100)
    total = flagged = 0
    for a, n in cj:
        end = next((x for x in sym_addrs if x > a), a + 0x4000)
        body = [x for x in addrs if a <= x < end]
        conds, bls = [], set()
        for k, x in enumerate(body):
            ins = asm[x]
            if COND.match(ins):
                if k > 0 and PROBE.match(asm.get(body[k - 1], "")):
                    continue
                conds.append((x, ins, body[max(0, k - 2):k]))
            if ins.startswith("bl\t") or ins.startswith("bl "):
                bls.add(demangle_short(ins.split()[-1]))
        short = re.sub(r"H.*$", "", demangle_short(n))
        total += 1
        bad_calls = sorted(b for b in bls if calls and calls.search(b))
        if conds or bad_calls:
            flagged += 1
        show = flt is None or flt.search(short)
        if not show and not bad_calls:
            continue
        mark = "  <==" if (conds or bad_calls) else ""
        if not quiet or conds or bad_calls:
            print(f"{short:<44} {len(body):>6} {len(conds):>5}  {' '.join(sorted(bls))}{mark}")
        if flt and flt.search(short):
            for x, ins, ctx in conds:
                print(f"      {x:x}: {ins:<30} <- {' | '.join(asm[y] for y in ctx)}")
            if not conds:
                print("      (no data-dependent conditional branches)")
    print("-" * 100)
    print(f"TOTAL cangjie_* functions={total}  flagged(non-probe cond branches or matched calls)={flagged}")
    return 1 if flagged and (flt or calls) else 0


if __name__ == "__main__":
    raise SystemExit(main())
