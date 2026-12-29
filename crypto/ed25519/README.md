# cangjie_ed25519

Ed25519 签名（RFC 8032），移植自 Go 标准库 `crypto/internal/fips140/edwards25519`，
面向交易所 API（如 Binance ed25519 请求签名）等场景。

## 用法

```cangjie
import cangjie_ed25519.newKeyFromSeed
import cangjie_ed25519.sign
import cangjie_ed25519.verify

let priv = newKeyFromSeed(seed)   // ?PrivateKey，seed 32 字节
let sig = sign(priv, message)     // 64 字节 R || S
let ok = verify(pub, message, sig)
priv.destroy()                    // 尽力擦除密钥材料，用完立即调用
```

`newPrivateKey` 解析 64 字节（seed || pub）形式。

## 恒定时间实现

- 域运算：edwards25519 5×51-bit limb，无分支进位提取；
- 标量算术：`src/fiat_scalar.cj` 由 `tools/translate_fiat.py` 从 Go
  `scalar_fiat.go`（fiat-crypto 形式化生成代码）机械翻译，Montgomery 域 4×64 limb，
  生产代码不含 BigInt；
- 复查方法：`python3 -I tools/audit_branches.py <二进制> --filter 'fiatScalar|^sc'`
  按下一个符号地址截取函数、用含 `b.hs/lo/hi/ls` 的正则统计条件分支——
  `fiat*` / `sc*64` / `scalarIsReduced` 应为 0。改动算术后必须重跑。

已知边界：`verify` 的 NAF 双标量乘为变时实现（仅公开数据，与 Go 一致）；
`destroy()` 为尽力擦除，未销毁副本仍可能残留。

## 正确性

RFC 8032 §7.1 官方向量、Go 1.27 oracle 随机向量、Python RFC 8032 独立 oracle、
fiat 层 42 组程序生成向量、32 线程并发签名/验签全部通过。

## 许可

BSD-3-Clause。`src/fiat_scalar.cj` 源自 fiat-crypto 生成代码，原 BSD 许可保留在文件头部。
