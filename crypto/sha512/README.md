# cangjie_sha512

SHA-512（FIPS 180-4）的纯仓颉实现，无 native、无 stdx 依赖。
起因：stdx.crypto.digest 的 SHA512 在 macOS 上经 native 层加载 libcrypto 会因安全策略
abort，本库彻底摆脱该依赖。K 常量与轮函数对照 Go `crypto/internal/fips140/sha512`。

## 用法

```cangjie
import cangjie_sha512.sha512

let digest = sha512(data)   // 64 字节 Array<Byte>
```

## 正确性

- 向量来自 Go `crypto/sha512` 与 Python `hashlib`（程序生成，非手抄）；
- 覆盖尾部填充两分支（rem < 112 与 rem ∈ [112,127]）、跨块、1,000,000 字节 'a'（NIST）。

## 许可

MIT（见 LICENSE）
