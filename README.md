# noble-ed25519

Fastest 5KB JS implementation of ed25519 signatures.

- ✍️ [EDDSA](https://en.wikipedia.org/wiki/EdDSA) signatures compliant with
  [RFC8032](https://tools.ietf.org/html/rfc8032), FIPS 186-5
- 🪢 Consensus-friendly, compliant with [ZIP215](https://zips.z.cash/zip-0215)
- 🔖 SUF-CMA (strong unforgeability under chosen message attacks) and
  SBS (non-repudiation / exclusive ownership)
- 🪶 3.7KB (gzipped)

The module is a sister project of [noble-curves](https://github.com/paulmillr/noble-curves).
Switch to drop-in noble-curves, if you need features like ristretto255, x25519, ed25519ph, hash-to-curve, oprf or improved side-channel resistance.

### This library belongs to _noble_ cryptography

> **noble-cryptography** — high-security, easily auditable set of contained cryptographic libraries and tools.

- Zero or minimal dependencies
- PGP-signed releases and transparent NPM builds
- All libraries:
  [ciphers](https://github.com/paulmillr/noble-ciphers),
  [curves](https://github.com/paulmillr/noble-curves),
  [hashes](https://github.com/paulmillr/noble-hashes),
  [post-quantum](https://github.com/paulmillr/noble-post-quantum),
  5kb [secp256k1](https://github.com/paulmillr/noble-secp256k1) /
  [ed25519](https://github.com/paulmillr/noble-ed25519), wasm [awasm-noble](https://github.com/paulmillr/awasm-noble)
- [Check out the homepage](https://paulmillr.com/noble/)
  for reading resources, documentation, and apps built with noble

## Usage

> `npm install @noble/ed25519`

```js
import * as ed from '@noble/ed25519';
(async () => {
  const { secretKey, publicKey } = await ed.keygenAsync();
  // const publicKey = await ed.getPublicKeyAsync(secretKey);
  const message = new TextEncoder().encode('hello noble');
  const signature = await ed.signAsync(message, secretKey);
  const isValid = await ed.verifyAsync(signature, message, publicKey);
})();
```

### Enabling synchronous methods

Only async methods are available by default, to keep the library dependency-free.
To enable sync methods:

> `npm install @noble/hashes`

```ts
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
// Sync methods can be used now:
const { secretKey, publicKey } = ed.keygen();
const msg = new TextEncoder().encode('hello noble');
// const publicKey = ed.getPublicKey(secretKey);
const sig = ed.sign(msg, secretKey);
const isValid = ed.verify(sig, msg, publicKey);
```

### React Native: polyfill getRandomValues and sha512

React Native does not provide secure getRandomValues by default.
This can't be securely polyfilled from our end, so one will need a RN-specific compile-time dep.

```ts
import 'react-native-get-random-values';
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
ed.hashes.sha512Async = (m: Uint8Array) => Promise.resolve(sha512(m));
```

## API

There are 4 main methods, which accept Uint8Array-s:

- `keygen()` and `keygenAsync()`
- `getPublicKey(secretKey)` and `getPublicKeyAsync(secretKey)`
- `sign(message, secretKey)` and `signAsync(message, secretKey)`
- `verify(signature, message, publicKey)` and `verifyAsync(signature, message, publicKey)`

### keygen

```typescript
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
(async () => {
  const keys = ed.keygen();
  const { secretKey, publicKey } = keys;
  const keysA = await ed.keygenAsync();
})();
```

### getPublicKey

```typescript
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
(async () => {
  const { secretKey: secretKeyA } = ed.keygen();
  const pubKey = ed.getPublicKey(secretKeyA);
  const pubKeyA = await ed.getPublicKeyAsync(secretKeyA);
  const pubKeyPoint = ed.Point.fromBytes(pubKey);
  const pubKeyExtended = ed.utils.getExtendedPublicKey(secretKeyA);
})();
```

Generates 32-byte public key from 32-byte private key.

- Some libraries have 64-byte private keys - those are just priv+pub concatenated
- Use `ExtendedPoint.fromHex(publicKey)` if you want to convert hex / bytes into Point.
  It will use decompression algorithm 5.1.3 of RFC 8032.
- Use `utils.getExtendedPublicKey` if you need full SHA512 hash of seed

### sign

```ts
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
(async () => {
  const { secretKey, publicKey } = ed.keygen();
  const message = new TextEncoder().encode('hello noble');
  const signature = ed.sign(message, secretKey);
  const signatureA = await ed.signAsync(message, secretKey);
})();
```

Generates deterministic EdDSA signature. `message` would be hashed by ed25519 internally.
For prehashed ed25519ph, switch to noble-curves.

### verify

```ts
import * as ed from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
ed.hashes.sha512 = sha512;
(async () => {
  const { secretKey, publicKey } = ed.keygen();
  const message = new TextEncoder().encode('hello noble');
  const signature = ed.sign(message, secretKey);
  const isValid = ed.verify(signature, message, publicKey);

  const isValidFips = ed.verify(signature, message, publicKey, { zip215: false });
  const isValidA = await ed.verifyAsync(signature, message, publicKey);
})();
```

Verifies EdDSA signature. Has SUF-CMA (strong unforgeability under chosen message attacks).
By default, follows ZIP215 [^1] and can be used in consensus-critical apps [^2].
`zip215: false` option switches verification criteria to strict
RFC8032 / FIPS 186-5 and provides non-repudiation with SBS (Strongly Binding Signatures) [^3].

> [!NOTE]
> Most other libraries don't have SUF-CMA & SBS - less optimal choice for their security.

> [!NOTE]
> Any message with pubkey from `ED25519_TORSION_SUBGROUP` would be valid in sigs under ZIP215.

### utils

A bunch of useful **utilities** are also exposed:

```typescript
import * as ed from '@noble/ed25519';
const { bytesToHex, hexToBytes, concatBytes, mod, invert, randomBytes } = ed.etc;
const { getExtendedPublicKey, getExtendedPublicKeyAsync, randomSecretKey } = ed.utils;
const { Point } = ed;
console.log(Point.CURVE(), Point.BASE);
```

## Security

The module was initially audited at v1 by cure53 in Feb 2022: [PDF](https://cure53.de/pentest-report_ed25519.pdf).

We cross-test against sister project [noble-curves](https://github.com/paulmillr/noble-curves), which was audited and provides improved security.

Since 3.3.0, it's being scanned by [Anthropic OSS Scanner](https://github.com/anthropics/oss-scanner).

### Constant-timeness

We're targeting algorithmic constant time. In JavaScript, the JIT compiler
(and, to a lesser degree, the garbage collector) make it impossible to *guarantee*
[timing attack](https://en.wikipedia.org/wiki/Timing_attack) resistance:
the engine may introduce secret-dependent branches or representation changes
regardless of how the source is written. This applies to every pure-JS
implementation, including this one. Even compiled languages without GC, such as Rust,
[can have constant-time code undone by the optimizer](https://www.chosenplaintext.ca/open-source/rust-timing-shield/security).
If you need strong side-channel guarantees, use audited native implementations
and keep in mind that JS cannot reliably zeroize secrets in memory.

### Supply chain security

- **Commits** are signed with PGP keys to prevent forgery.
- **Releases** are made transparently through token-less GitHub CI and Trusted Publishing.
- **Rare releasing** is practiced to minimize the need for re-audits by end-users.
- **Dependencies** are minimized and strictly pinned to reduce supply-chain risk.
- **Dev dependencies** are excluded from end-user installs; they’re only used for development and build steps.

### Randomness

We rely on the built-in
[`crypto.getRandomValues`](https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues),
which is considered a cryptographically secure PRNG.

Browsers have had weaknesses in the past - and could again - but implementing a userspace CSPRNG is even worse, as there’s no reliable userspace source of high-quality entropy.

### Testing

`npm install && npm run build && npm test` builds the code and runs the main suite.

- **Reference vectors:** NIST ACVP EdDSA KeyGen / KeyVer / SigGen / SigVer (Ed25519),
  RFC 8032 section 7, Wycheproof `ed25519_test` (current and legacy files; legacy also
  checks `sign`), ed25519.cr.yp.to `sign.input`, ZIP-215 compliance vectors,
  "Taming the many EdDSAs" (eprint 2020/1244) edge cases, Monero scalar-mult vectors
- **Daily coverage-guided fuzzing:** every day,
  [noblefuzz](https://github.com/paulmillr/cryptofuzz/)
  fuzzes the latest commit for ~2 hours. It is guided by branch coverage plus
  operation-combination and length-bucket features, mutates encoded keys, points and
  signatures, and checks results against Node/OpenSSL and libsodium (WASM).
  The corpus persists between runs; failures are saved as replayable reproducers
- **Property-based tests:** seeded random seeds and messages, misaligned and `Buffer`-backed
  views, structure-aware signature / public key mutations (sign-bit and R/S bit flips,
  low-order and non-canonical points)
- **Cross-checks:** `getPublicKey`, deterministic `sign` and strict `verify` (incl. mutated
  signatures) against `node:crypto` Ed25519
- **ZIP-215 vs strict RFC 8032:** strict acceptance implies ZIP-215 acceptance; non-canonical
  `S >= n`, small-order R/A and identity-R forgeries are rejected
- **Curve arithmetic:** group laws, multiply by curve order, torsion subgroup and cofactor
  clearing, small-order points against a naive reference, `fromBytes`/`toBytes`/`fromAffine`
  round-trips
- **Misuse & hardening:** prototype pollution of `zip215`, cross-realm (`node:vm`) and exotic
  option objects, non-boolean options, typed-array subclasses spoofing `Uint8Array`, detached
  buffers, inputs mutated during verification and re-entrant hashing, outputs must not alias
  inputs, inputs must stay unmodified, SHA-512 providers returning the wrong type or length
- **Sync/async parity:** `getPublicKeyAsync`, `signAsync` and `verifyAsync` must match their
  sync versions

## Speed

    npm run bench

Benchmarks measured with Apple M4.

    init 11ms
    keygen x 14,467 ops/sec @ 69μs/op
    sign x 7,275 ops/sec @ 137μs/op
    verify x 2,004 ops/sec @ 498μs/op

    keygenAsync x 12,822 ops/sec @ 77μs/op
    signAsync x 5,902 ops/sec @ 169μs/op
    verifyAsync x 1,955 ops/sec @ 511μs/op

    Point.fromBytes x 36,545 ops/sec @ 27μs/op


Compare to alternative implementations:

    tweetnacl@1.0.3 getPublicKey x 1,808 ops/sec @ 552μs/op ± 1.64%
    tweetnacl@1.0.3 sign x 651 ops/sec @ 1ms/op
    ristretto255@0.1.2 getPublicKey x 640 ops/sec @ 1ms/op ± 1.59%
    sodium-native#sign x 83,654 ops/sec @ 11μs/op

## License

The MIT License (MIT)

Copyright (c) 2019 Paul Miller [(https://paulmillr.com)](https://paulmillr.com)

See LICENSE file.

[^1]: https://zips.z.cash/zip-0215

[^2]: https://hdevalence.ca/blog/2020-10-04-its-25519am

[^3]: https://eprint.iacr.org/2020/1244
