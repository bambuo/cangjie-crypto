# cangjie-crypto

Cangjie（仓颉）密码学库：为交易所 API 对接等场景提供纯仓颉实现的密码学原语，
不依赖 native 库与 stdx，可单独发布到仓颉中心仓。

## 文档

- [术语表](docs/术语表.md)——密码学/工程术语的中英对照与项目内语义
- [编码规范](docs/编码规范.md)——命名、可见性、恒定时间编码、测试与 lint 处置

## 模块

| 模块 | 包名 | 说明 |
|------|------|------|
| `crypto/ed25519` | `cangjie_ed25519` | Ed25519 签名（RFC 8032），移植自 Go 标准库，含 fiat-crypto 恒定时间 mod L 标量算术 |
| `crypto/sha512` | `cangjie_sha512` | SHA-512（FIPS 180-4），纯仓颉实现 |
| `encoding/hex` | `cangjie_hex` | hex 编解码（`Array<Byte>` <-> hex `String`） |
| `demo` | `cangjie_crypto_demo` | 演示可执行程序（RFC 8032 TEST 1，不发布） |

依赖方向：`cangjie_ed25519` → `cangjie_sha512`；测试另依赖 `cangjie_hex`。

## 用法

```cangjie
import cangjie_ed25519.newKeyFromSeed
import cangjie_ed25519.sign
import cangjie_ed25519.verify

let priv = newKeyFromSeed(seed)          // ?PrivateKey
let sig = sign(priv, message)             // 64 字节 R || S
let ok = verify(priv.publicKey, message, sig)
priv.destroy()                            // 尽力擦除密钥材料，用完立即调用
```

## 构建

```sh
cjpm build    # workspace 内全部模块
cjpm test     # 全部测试
cjpm run --name cangjie_crypto_demo
```

## 版本策略

中央仓/cjpm 对 `version` 的校验比标准 semver 更严：只接受 `X.Y.Z` 三段数字，
pre-release（`0.1.0-rc.1`）和 build metadata（`0.1.0+build`）均被拒绝（实测）。
因此采用 **CalVer 点分 + tag 追溯**（已实机验证可打包）：

- `version = "0.YYYYMMDD.N"` —— 日期进次版本号，N 为当天发布序号（如 `0.20261230.1`）；
- `tag = ["<git 短哈希>", "YYYYMMDD"]` —— 提交哈希与日期进 meta-data 的 tag 字段，
  产物与源码 commit 一一对应；
- 同模块名+版本只能发布一次，重发必须递增 N。

## 发布到仓颉中心仓

按依赖顺序发布（`cjpm bundle` 拒绝 path 依赖格式，发布前需把依赖改为中央仓版本格式）：

1. 在中心仓个人中心创建 API Token，项目根放置 `cangjie-repo.toml`
   （registry = `https://pkg.cangjie-lang.cn/registry` + token；已在 .gitignore，勿提交）；
2. `encoding/hex`（无依赖）→ `crypto/sha512`（test 依赖改 `cangjie_hex = "0.1.0"`）
   → `crypto/ed25519`（依赖改 `cangjie_sha512 = "0.1.0"`）；
3. 各模块目录内 `cjpm bundle && cjpm publish`；同模块名+版本只能发一次，重发须升版本。

macOS 下 bundle/cjlint 需 `CANGJIE_HOME` 且 `DYLD_LIBRARY_PATH` 包含
`$CANGJIE_HOME/tools/lib` 与 OpenSSL 3 的 lib 目录（cjpm 内部用 stdx SHA256 算校验和，
缺 OpenSSL 3 会在校验和阶段 SIGABRT）。

cjlint 告警策略：公开 API 的 G.ERR.01（异常注释）已修复；G.VAR.02（变量最小化作用域）
与密码学恒定时间代码的中间变量写法系统性冲突（如 fiat 层、标量乘窗口），有意不修，
bundle 对 warning 不阻断。

## 安全性

- **恒定时间**：域运算（edwards25519 5×51 limb）、标量算术（fiat-crypto 机械翻译自
  Go `crypto/internal/fips140/edwards25519/scalar_fiat.go`，Montgomery 域 4×64 limb）
  均为无分支直线代码；生产二进制不含 BigInt。反汇编复查方法见各源文件头部声明，
  复查工具：`python3 -I tools/audit_branches.py <二进制> --filter 'fiatScalar|^sc'`。
- **已知边界**：`verify` 的 NAF 双标量乘为变时实现（仅处理公开数据，与 Go 标准库一致）；
  `PrivateKey.destroy()` 为尽力擦除，未销毁的副本仍可能残留。
- 测试覆盖：RFC 8032 官方向量、Go/Python 双 oracle、fiat 层程序生成向量（42 组）、
  32 线程并发签名/验签、100 万字节 SHA-512。

## 许可

按模块区分（各模块根目录有 LICENSE 文件，cjpm.toml 的 license 字段同步）：

- `cangjie_hex` / `cangjie_sha512`：**MIT**（原创/独立实现）
- `cangjie_ed25519`：**BSD-3-Clause**——移植自 Go 标准库，且 `src/fiat_scalar.cj`
  是 fiat-crypto 生成代码的机械翻译，其 BSD 许可要求再分发时保留原声明（已保留在
  该文件头部），故不可改标 MIT
