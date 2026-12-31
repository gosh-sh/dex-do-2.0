# SNP attestations with key manifest v2

On 27 December 2026 a running miner of the test network on each of two machines
answered POST /v1/attest for the same recorded challenge. The supplied UTC
clock reads 22:13:37 (1798409617). Release
`79df659abab4003e11dd614f49980bb37d92dc2eb97097eff849764aec348504`.

The two responses, challenge and release policy retain their original bytes.
The seller cached the Turin VCEK under SHA-256 of its request path. The ASK and
ARK are the first and second DER certificates from the recorded AMD PEM chain.
Both DER CRLs are recorded responses. The Milan VCEK was retrieved from AMD on 27 December 2026 at 22:31 UTC using the recorded chip and reported TCB. No TLS handshake or owner-binding status was captured.

SHA-256 of the fixture files follows.

```text
69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd  ark-milan.der
67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b  ask-milan.der
2a267859c64bb31e441b17fba781dfe20cf7cb1d7918f1f1963327d9d2118a46  vcek-280ba7f331c60ab6bc1e9bf9c6c0caf3c11993662c28a4c6992019e9241bd2c1.der
ed25d4bf564f383b5d26475f59bf4f111d419b3f03cf19c16598146426ba6584  vcek-Milan.crl
1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a  ark.der
5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185  ask.der
f86defe9dcbb6158d3002adf07b9639956c096dd1307d5de4e6c584046f9464f  milan.json
cc1cad67123da97ce16569dde31d9e9e20a641e78fade333e9251486f99c479e  miner-policy.json
4c5df799ba31b646ffba8d651ed0a8693a3cc1568099dc68aa52091915cad609  nonce.txt
0a1de6a75793124a050ea385ea9040402a3961f4a12bffa6a69141c622443229  turin.json
f2aba7aca7d6b921ec439ae5b9aaa180d615a55e2de4cd4e5def6b56f2512c72  vcek-8ed9024dce2736a0d0b99955eff2077c7bfe7f31e96b3bd72c6a1cc22502ae5f.der
736c359524bab68e257380ff2174f1aa7792aadb561b5959eafbcce9d86356d5  vcek-Turin.crl
```
