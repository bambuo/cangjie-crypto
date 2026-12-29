# AGENTS.md — cangjie-crypto 项目开发规范

用仓颉（Cangjie 1.2.1）实现的密码学库（Ed25519 / SHA-512 / hex），workspace 四模块，
已发布仓颉中央仓（GitHub: bambuo/cangjie-crypto）。

## 0. 开发前必读

- **写/改任何 `.cj` 代码前，先加载 `cangjie-coding` 技能**（Skill 调用名：`cangjie-coding`），
  用它的 `search_docs.py` 查证 API 签名与语法，不要凭记忆或类推其他语言写仓颉代码。
- 查证一批（每意图一个 `--query`）→ 动手编辑 → 构建验收，不要连续查库。

## 1. 构建与验收命令

```sh
export SDKROOT=$(xcrun --show-sdk-path)   # 链接必需
cjpm build          # workspace 全部模块
cjpm test           # 全部测试（当前 21 个）
# 运行二进制另需：
export DYLD_LIBRARY_PATH=~/Library/Cangjie/1.2.1/runtime/lib/darwin_aarch64_cjnative:~/Library/Cangjie/1.2.1/lib/darwin_aarch64_cjnative
# bundle/publish/lint 另需：
export CANGJIE_HOME=~/Library/Cangjie/1.2.1
export DYLD_LIBRARY_PATH=/opt/homebrew/opt/openssl@3/lib:~/Library/Cangjie/1.2.1/tools/lib:$DYLD_LIBRARY_PATH
```

改动密码学算术后必须追加恒定时间复查（见 §3）。

## 2. 工程结构

```
crypto/ed25519    cangjie_ed25519   依赖 cangjie_sha512；对外仅 PrivateKey/newKeyFromSeed/
                                    newPrivateKey/sign/verify + hex 便利函数
crypto/sha512     cangjie_sha512    仅导出 sha512()
encoding/hex      cangjie_hex       hexToBytes/bytesToHex
demo              cangjie_crypto_demo  可执行演示（不发布）
tools/            translate_fiat.py / gen_scalar_tests.py / audit_branches.py
```

- 可见性：实现类型（Element/Point/Scalar 及方法）一律包内私有，不加 public；
  新增对外 API 需有理由并在模块 README 登记。
- 包内顶层 `let` 常量必须**先定义后使用**（按文件名字母序）；函数可前向引用。
  `fiat_scalar.cj` 文件名以 f 开头是有意的（排在 scalar.cj 前）。
- 每个库模块必须有：README.md（bundle 硬检查）、LICENSE、cjpm.toml 元数据
  （license 用**数组** `["MIT"]`，字符串会被静默忽略）。
- 许可：hex/sha512 = MIT；**ed25519 = BSD-3-Clause，禁止改成 MIT**
  （Go stdlib 移植 + fiat-crypto 生成代码的保留义务）。

## 3. 密码学代码规范（恒定时间）

这是本项目最核心的纪律，违反即安全缺陷：

1. **处理秘密数据（私钥、nonce、标量）的函数必须标 `@OverflowWrapping`**。
   不加时编译器会为整型转换插 `cmp #Int64Max; b.hi`、为算术插 `cset vs; tbnz`
   ——这些分支以秘密为条件。注意 `@OverflowWrapping` 不豁免移位量检查。
2. **写无分支惯用法，禁 `if (x < y) {1} else {0}`**（release 下保留为条件分支）：
   进位提取用 `((a>>32)+(b>>32)+(lo>>32))`；等值比较折叠位后 `1 - (d & 1)`。
3. **生产代码禁用 `std.math.numeric.BigInt`**（`%`/`*`/`toBytes` 变时）；仅测试可用。
4. **改动 field/point/scalar/fiat_scalar/sha512 任何算术后必须复查**：
   ```sh
   cjpm test
   python3 -I tools/audit_branches.py target/release/bin/cangjie_crypto_demo --filter 'fiatScalar|^sc(Mul|Add|Sub)64|scalarIsReduced'
   ```
   门槛：上述函数 0 数据依赖分支（脚本按下一个符号地址截取、正则含
   `b.hs/lo/hi/ls`、排除 `cmp sp` 栈探测）。允许存在的与数据无关分支：
   长度检查、循环边界、循环变量溢出检查、常量索引的数组边界。
   `nonAdjacentForm` 变时是有意的（仅用于验签的公开数据）。
5. **生成文件必须改生成器再重新生成，禁止手改**：
   `src/fiat_scalar.cj` ← `python3 -I tools/translate_fiat.py <Go scalar_fiat.go 路径> <输出>`；
   ed25519 的 scalar 测试块 ← `python3 -I tools/gen_scalar_tests.py crypto/ed25519/src/ed25519_test.cj`。
   两者均幂等（先剥标记块再插入）。

## 4. 仓颉语法陷阱（本项目实战记录）

- `this` 不是 `self`；`mut func` 内 `this` 不能作表达式，拷贝用 `copyOf()`。
- Array 下标表达式是右值，不能对它调 mut 方法：取出→改→放回。
- struct 是值语义：赋值/传参产生副本，密钥材料副本各自残留（destroy 的已知局限）。
- 捕获 `var` 的 lambda 不能作参数传递（内联 try/catch 计数代替 expectThrows）。
- 超出 Int64 的整数字面量必须带 `u64` 后缀（`0xffffffffffffffffu64`）。
- 数组字面量的元组元素**必须各自加括号** `(a, b), (c, d)`；不加会静默合并成大元组
  （无类型标注时能编译但 size==1 漏测）——生成测试向量必须带数量守卫
  `check(cases.size == N, ...)`。
- 实例方法与静态方法不能同名重载。

## 5. 测试规范

- **测试常量一律程序生成 + 脚本写入，禁止手抄**（本项目手抄错过 5 处 limb
  和 1 处减法操作数顺序——后者被 8 个用例当场抓住）。
- 三层 oracle：RFC 8032 官方向量、Go 标准库随机向量、Python 独立实现。
- 向量数组必须带数量守卫；边界值（0、全 1、L-1、L、最大 limb）显式覆盖。

## 6. cjlint 处置策略

- **publish 把 error 级（MANDATORY）当硬门槛**（bundle 只是 warning），发布前必须清零：
  - G.ERR.01：函数文档注释加 `// Throws:\n// IllegalArgumentException - 原因`。
  - G.OTH.02（公开测试向量 hex 被误判敏感信息）：`// cjlint-ignore !G.OTH.02 描述`
    行内屏蔽，或 `-start`/`-end` 块级屏蔽（三个词与规则名必须同一行）。
  - G.OTH.03（URL）：块注释内行内屏蔽无效，去 `https://` 前缀。
- **G.VAR.02 / G.EXP.05 有意不修**：对密码学中间变量写法系统性误报，为 lint
  重构恒定时间代码的风险大于收益。

## 7. 发布流程（中央仓）

1. 版本：`0.YYYYMMDD.N`（N=当天序号）+ `tag = ["<git 短哈希>", "YYYYMMDD"]`。
   version 只接受 `X.Y.Z`（`-rc`/`+build`/日期-哈希连字符形式均被拒）。
2. 把根目录 `cangjie-repo.toml`（含 token，已被 .gitignore 挡住，勿提交）
   **复制进要发布的模块目录**——cjpm 只读当前模块目录的该文件，读根目录的会 401。
3. 依赖按发布顺序切成中央仓格式：`cangjie_hex = "0.20261230.1"`：
   hex（无依赖）→ sha512（test-dep）→ ed25519（dep + test-dep）。
4. 模块目录内 `cjpm publish`（内部会跑测试 + lint）。新发布包**索引约 1 分钟后生效**，
   期间下游依赖解析 404 属正常，等待重试。
5. 同模块名+版本只能发一次，重发必须递增 N。

## 8. 已知边界（不要"顺手修"）

- `verify` 的 NAF 双标量乘为变时实现（仅公开数据，与 Go 标准库一致）。
- `PrivateKey.destroy()` 是尽力擦除；未销毁副本仍可能残留（值语义固有）。
- struct 构造走 `__CGP` 堆分配路径：CT 可接受，是性能而非安全问题。
