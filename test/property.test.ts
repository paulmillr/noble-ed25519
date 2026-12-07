import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok } from 'node:assert';
import { Buffer } from 'node:buffer';
import {
  createPrivateKey,
  createPublicKey,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import { ed25519 as ed } from './ed25519.helpers.ts';

const isDeno = 'deno' in process.versions;
const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;
const PKCS8_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 3);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input`);
}

function nodeKeyPairFromSeed(seed: Uint8Array) {
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey);
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return { privateKey, publicKey, pubBytes: Uint8Array.from(spki.subarray(spki.length - 32)) };
}

describe('property', () => {
  if (!isDeno) {
    it('Node node:crypto differential: getPublicKey, deterministic sign, sync/async parity, and ZIP-215 superset', async () => {
      await fc.assert(
        fc.asyncProperty(
          fc.bytes({ minLength: 32, maxLength: 32 }),
          fc.bytes({ minLength: 0, maxLength: 128 }),
          fc.constantFrom(0, 1, 2, 3, 4),
          fc.constantFrom(0x00, 0x01, 0xec, 0xed, 0xff),
          fc.int({ min: 0, max: 3 }),
          fc.constantFrom(false, true),
          async (seed, msg, mutMode, lowByte, offset, asBuffer) => {
            const seedW = wrapBytes(seed, offset, asBuffer);
            const msgW = wrapBytes(msg, (offset + 1) & 3, !asBuffer);
            const nk = nodeKeyPairFromSeed(seed);

            const pub = ed.getPublicKey(seedW.view);
            const pubAsync = await ed.getPublicKeyAsync(seedW.view);
            eql(pub, nk.pubBytes, 'getPublicKey vs node:crypto');
            eql(pubAsync, pub, 'getPublicKeyAsync parity');
            assertOwnedOutput(pub, [seedW], 'getPublicKey');

            const sig = ed.sign(msgW.view, seedW.view);
            const sigAsync = await ed.signAsync(msgW.view, seedW.view);
            const nSig = Uint8Array.from(nodeSign(null, msg, nk.privateKey));
            eql(sig, nSig, 'sign vs node:crypto');
            eql(sigAsync, sig, 'signAsync parity');
            assertOwnedOutput(sig, [seedW, msgW], 'sign');

            ok(ed.verify(sig, msgW.view, pub, { zip215: false }));
            ok(ed.verify(sig, msgW.view, pub, { zip215: true }));
            ok(await ed.verifyAsync(sig, msgW.view, pub, { zip215: false }));
            ok(nodeVerify(null, msg, nk.publicKey, sig));

            // Structure-aware raw mutation: sign-bit flip, R/S bit flip, low-order/non-canonical point
            const badSig = sig.slice();
            const badPub = pub.slice();
            if (mutMode === 0) badSig[63] ^= 0x80;
            else if (mutMode === 1) badSig[0] ^= 1;
            else if (mutMode === 2) badSig[32] ^= 0x40;
            else if (mutMode === 3) {
              badSig.fill(0, 0, 32);
              badSig[0] = lowByte;
            } else {
              badPub.fill(0);
              badPub[0] = lowByte;
            }

            const strict = ed.verify(badSig, msg, badPub, { zip215: false });
            const zip215 = ed.verify(badSig, msg, badPub, { zip215: true });
            eql(await ed.verifyAsync(badSig, msg, badPub, { zip215: false }), strict);
            ok(!strict || zip215, 'strict => zip215 superset invariant');
            if (mutMode !== 4) {
              eql(
                strict,
                nodeVerify(null, msg, nk.publicKey, badSig),
                'strict verify == nodeVerify'
              );
            }

            assertUnmodified(seedW, 'seed');
            assertUnmodified(msgW, 'msg');
          }
        ),
        { numRuns: 30 }
      );
    });
  }
});

should.runWhen(import.meta.url);
