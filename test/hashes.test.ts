import { sha512 } from '@noble/hashes/sha2.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, rejects, throws } from 'node:assert';
import * as ed from '../index.ts';

describe('hashes', () => {
  it('signing reads the current provider at each hash step', async () => {
    const prev = ed.hashes.sha512;
    const prevAsync = ed.hashes.sha512Async;
    const msg = Uint8Array.of(1);
    const seed = new Uint8Array(32);
    try {
      ed.hashes.sha512 = (input) => {
        ed.hashes.sha512 = undefined;
        return sha512(input);
      };
      throws(() => ed.sign(msg, seed), /hashes\.sha512 not set/);

      ed.hashes.sha512Async = async (input) => sha512(input);
      const signing = ed.signAsync(msg, seed);
      const failure = new Error('replacement provider called');
      ed.hashes.sha512Async = async () => {
        throw failure;
      };
      await rejects(signing, (error) => error === failure);

      ed.hashes.sha512 = sha512;
      ed.hashes.sha512Async = async (input) => sha512(input);
      eql(await ed.signAsync(msg, seed), ed.sign(msg, seed));
    } finally {
      ed.hashes.sha512 = prev;
      ed.hashes.sha512Async = prevAsync;
    }
  });

  it('verification hashes empty input after a decode failure in both modes', async () => {
    const prev = ed.hashes.sha512;
    const prevAsync = ed.hashes.sha512Async;
    const sig = new Uint8Array(64).fill(0xff);
    const msg = Uint8Array.of(1);
    const pk = ed.Point.BASE.toBytes();
    const inputs: number[] = [];
    const record = (input: Uint8Array) => {
      inputs.push(input.length);
      return sha512(input);
    };
    try {
      ed.hashes.sha512 = record;
      ed.hashes.sha512Async = async (input) => record(input);
      eql(ed.verify(sig, msg, pk), false);
      eql(await ed.verifyAsync(sig, msg, pk), false);
      eql(inputs, [0, 0]);

      ed.hashes.sha512 = () => new Uint8Array(0);
      ed.hashes.sha512Async = async () => new Uint8Array(0);
      throws(() => ed.verify(sig, msg, pk), /digest/);
      await rejects(() => ed.verifyAsync(sig, msg, pk), /digest/);
    } finally {
      ed.hashes.sha512 = prev;
      ed.hashes.sha512Async = prevAsync;
    }
  });

  it('ed.hash() rejects a non-Uint8Array message before calling the configured SHA-512 provider', () => {
    const prev = ed.hashes.sha512;
    let called = false;
    try {
      ed.hashes.sha512 = () => {
        called = true;
        return new Uint8Array(64);
      };
      throws(() => ed.hash('abc' as unknown as Uint8Array), /"message" expected Uint8Array/);
      eql(called, false);
    } finally {
      ed.hashes.sha512 = prev;
    }
  });

  it('ed.hash() rejects configured SHA-512 providers that return the wrong type or a digest not exactly 64 bytes', () => {
    const prev = ed.hashes.sha512;
    try {
      ed.hashes.sha512 = () => new Uint8Array([1, 2, 3]);
      throws(() => ed.hash(new Uint8Array([9])), /digest/);
      ed.hashes.sha512 = () => 'not-bytes' as unknown as Uint8Array;
      throws(() => ed.hash(new Uint8Array([9])), /digest/);
    } finally {
      ed.hashes.sha512 = prev;
    }
  });

  it('getPublicKey()/getPublicKeyAsync() reject configured providers that return digests not exactly 64 bytes', async () => {
    const sk = new Uint8Array(32).fill(7);
    const prevSync = ed.hashes.sha512;
    try {
      ed.hashes.sha512 = () => new Uint8Array([1, 2, 3]);
      throws(() => ed.getPublicKey(sk), /digest/);
    } finally {
      ed.hashes.sha512 = prevSync;
    }
    const prevAsync = ed.hashes.sha512Async;
    try {
      ed.hashes.sha512Async = async () => new Uint8Array([1, 2, 3]);
      await rejects(() => ed.getPublicKeyAsync(sk), /digest/);
    } finally {
      ed.hashes.sha512Async = prevAsync;
    }
  });

  it('sign/signAsync/verify/verifyAsync reject configured SHA-512 providers that return digests not exactly 64 bytes', async () => {
    const msg = new Uint8Array([9]);
    const sk = new Uint8Array(32).fill(7);
    const sig = new Uint8Array(64);
    const pk = new Uint8Array(32);
    const prevSync = ed.hashes.sha512;
    try {
      ed.hashes.sha512 = () => new Uint8Array([1, 2, 3]);
      throws(() => ed.sign(msg, sk), /digest/);
      throws(() => ed.verify(sig, msg, pk), /digest/);
    } finally {
      ed.hashes.sha512 = prevSync;
    }
    const prevAsync = ed.hashes.sha512Async;
    try {
      ed.hashes.sha512Async = async () => new Uint8Array([1, 2, 3]);
      await rejects(() => ed.signAsync(msg, sk), /digest/);
      await rejects(() => ed.verifyAsync(sig, msg, pk), /digest/);
    } finally {
      ed.hashes.sha512Async = prevAsync;
    }
  });
});

it.runWhen(import.meta.url);
