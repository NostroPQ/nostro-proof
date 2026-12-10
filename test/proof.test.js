import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  FIELDS, SIGNATURES, SIGNED_SIZE, PAYMENT_SIZE, LATTICE_SIGNATURE_AT, HASH_SIGNATURE_AT,
  createKeys, keysAddress, addressOf, signPayment, decodePayment, checkPayment, flipBit,
  fromNumber, toNumber, decodeAddress,
} from '../lib/payment.js';
import { runProof, formatReport } from '../proof.mjs';

const proofPath = fileURLToPath(new URL('../proof.mjs', import.meta.url));
const keys = createKeys();
const to = `0x${'ab'.repeat(32)}`;
const payment = signPayment(keys, { to, amount: 1000n, fee: 10n, nonce: 7n }, 'testnet');

test('sizes match the chain format', () => {
  assert.deepEqual(FIELDS, { version: 1, latticeKey: 1952, hashKey: 32, to: 32, amount: 8, fee: 8, nonce: 8 });
  assert.deepEqual(SIGNATURES, { latticeSignature: 3309, hashSignature: 7856 });
  assert.equal(SIGNED_SIZE, 2041);
  assert.equal(PAYMENT_SIZE, 13206);
  assert.equal(payment.length, 13206);
  assert.equal(LATTICE_SIGNATURE_AT, 2041);
  assert.equal(HASH_SIGNATURE_AT, 2041 + 3309);
});

test('the payment bytes are laid out field by field', () => {
  assert.equal(payment[0], 1);
  assert.deepEqual(payment.subarray(1, 1953), keys.lattice.publicKey);
  assert.deepEqual(payment.subarray(1953, 1985), keys.hash.publicKey);
  assert.deepEqual(payment.subarray(1985, 2017), decodeAddress(to));
  assert.equal(toNumber(payment.subarray(2017, 2025)), 1000n);
  assert.equal(toNumber(payment.subarray(2025, 2033)), 10n);
  assert.equal(toNumber(payment.subarray(2033, 2041)), 7n);
});

test('decoding gives back the details and the sender address', () => {
  const decoded = decodePayment(payment);
  assert.equal(decoded.from, keysAddress(keys));
  assert.equal(decoded.to, to);
  assert.equal(decoded.amount, 1000n);
  assert.equal(decoded.fee, 10n);
  assert.equal(decoded.nonce, 7n);
});

test('the address is 0x and 64 hex digits, from both public keys', () => {
  const address = keysAddress(keys);
  assert.match(address, /^0x[0-9a-f]{64}$/);
  assert.equal(address, addressOf(keys.lattice.publicKey, keys.hash.publicKey));
  assert.notEqual(address, keysAddress(createKeys()));
});

test('the same seeds give the same keys and address', () => {
  const a = createKeys(new Uint8Array(32).fill(1), new Uint8Array(48).fill(2));
  const b = createKeys(new Uint8Array(32).fill(1), new Uint8Array(48).fill(2));
  assert.equal(keysAddress(a), keysAddress(b));
});

test('the untouched payment is accepted', () => {
  assert.deepEqual(checkPayment(payment, 'testnet'), { lattice: true, hash: true, accepted: true });
});

test('one flipped bit in the ML-DSA signature is refused', () => {
  for (const at of [LATTICE_SIGNATURE_AT, LATTICE_SIGNATURE_AT + 1654, HASH_SIGNATURE_AT - 1]) {
    const result = checkPayment(flipBit(payment, at, 3), 'testnet');
    assert.equal(result.lattice, false);
    assert.equal(result.hash, true);
    assert.equal(result.accepted, false);
  }
});

test('one flipped bit in the SLH-DSA signature is refused', () => {
  for (const at of [HASH_SIGNATURE_AT, HASH_SIGNATURE_AT + 3928, PAYMENT_SIZE - 1]) {
    const result = checkPayment(flipBit(payment, at, 5), 'testnet');
    assert.equal(result.lattice, true);
    assert.equal(result.hash, false);
    assert.equal(result.accepted, false);
  }
});

test('one flipped bit in the signed part is refused by both', () => {
  const result = checkPayment(flipBit(payment, 2020), 'testnet');
  assert.deepEqual(result, { lattice: false, hash: false, accepted: false });
});

test('the payment is refused on another network (replay protection)', () => {
  assert.deepEqual(checkPayment(payment, 'mainnet'), { lattice: false, hash: false, accepted: false });
});

test('wrong sizes, versions, addresses and amounts are rejected', () => {
  assert.throws(() => decodePayment(payment.subarray(0, PAYMENT_SIZE - 1)));
  assert.throws(() => decodePayment(flipBit(payment, 0, 1)));
  assert.throws(() => decodeAddress('0x1234'));
  assert.throws(() => signPayment(keys, { to, amount: 0n, fee: 0n, nonce: 0n }, 'testnet'));
  assert.throws(() => fromNumber(1n << 64n, 8));
  assert.throws(() => fromNumber(-1n, 8));
});

test('runProof meets every expectation', () => {
  const report = runProof();
  assert.equal(report.ok, true);
  assert.equal(report.sizesOk, true);
  assert.equal(report.checks.length, 4);
  assert.ok(report.checks.every(check => check.pass));
  assert.equal(report.checks[0].result.accepted, true);
  assert.ok(report.checks.slice(1).every(check => check.result.accepted === false));
  const text = formatReport(report);
  assert.match(text, /Untouched payment: accepted\s*$/);
});

test('the command prints a report and exits with 0', () => {
  const out = execFileSync(process.execPath, [proofPath], { encoding: 'utf8' });
  assert.match(out, /Payment in total\s+13,206/);
  assert.match(out, /Untouched payment: accepted/);
});

test('--json prints machine-readable output', () => {
  const run = spawnSync(process.execPath, [proofPath, '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 0);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.sizes.total, 13206);
  assert.equal(report.network, 'testnet');
});
