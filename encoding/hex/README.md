# cangjie_hex

hex 编解码工具：`Array<Byte>` <-> hex `String`，供 `cangjie_ed25519` / `cangjie_sha512`
的测试与其他密码学模块复用。

## 用法

```cangjie
import cangjie_hex.hexToBytes
import cangjie_hex.bytesToHex

let bytes = hexToBytes("9d61b19d")   // Array<Byte>
let hex = bytesToHex(bytes)          // "9d61b19d"
```

非法字符抛 `IllegalArgumentException`；输入长度为奇数时按 `s.size / 2` 解码前缀字节。

## 测试

```sh
cd encoding/hex && cjpm test
```

## 许可

MIT（见 LICENSE）
