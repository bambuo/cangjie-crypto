/*
 * cangjie-crypto 演示：RFC 8032 §7.1 TEST 1（空消息），验证 ed25519 库链路。
 */

package cangjie_crypto_demo

import std.time.MonoTime
import cangjie_ed25519.newKeyFromSeed
import cangjie_ed25519.sign
import cangjie_ed25519.verify
import cangjie_hex.hexToBytes
import cangjie_hex.bytesToHex

main(): Int64 {
    println("cangjie-crypto ed25519 (edwards25519, ported from Go stdlib)")

    let seed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    let msg = hexToBytes("")

    if (let Some(p) <- newKeyFromSeed(seed)) {
        println("seed    = ${bytesToHex(p.seed)}")
        println("pubkey  = ${bytesToHex(p.publicKey)}")

        let start = MonoTime.now()
        let sig = sign(p, msg)
        let elapsed = MonoTime.now() - start

        println("sig     = ${bytesToHex(sig)}")
        println("sign    = ${elapsed.toMilliseconds()} ms")
        println("verify  = ${verify(p.publicKey, msg, sig)}")
    } else {
        println("bad seed length")
        return 1
    }
    return 0
}
