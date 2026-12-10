// A Nostro payment (version 1, keys included): its one byte form, its two signatures, and the checks.
//
// Layout, every field a fixed size, numbers big-endian:
//
//   version 1 | ML-DSA-65 public key 1952 | SLH-DSA-SHA2-128s public key 32 | to 32 | amount 8 | fee 8 | nonce 8
//   then      | ML-DSA-65 signature 3309  | SLH-DSA-SHA2-128s signature 7856
//
// Both signatures cover the same message: "Nostro payment v1\n" + network name + "\n" + the signed bytes.
// A payment is accepted when both signatures are valid, and refused otherwise.
import { webcrypto } from 'node:crypto';
import { sha256 } from '../vendor/hashes/sha2.js';
import { ml_dsa65 } from '../vendor/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '../vendor/post-quantum/slh-dsa.js';

export const LABEL = 'Nostro payment v1';
export const VERSION = 1;

// The signed part, in order. Sizes in bytes.
export const FIELDS = Object.freeze({
  version: 1,
  latticeKey: ml_dsa65.lengths.publicKey, // 1952
  hashKey: slh_dsa_sha2_128s.lengths.publicKey, // 32
  to: 32,
  amount: 8,
  fee: 8,
  nonce: 8,
});
// The two signatures that follow it.
export const SIGNATURES = Object.freeze({
  latticeSignature: ml_dsa65.lengths.signature, // 3309
  hashSignature: slh_dsa_sha2_128s.lengths.signature, // 7856
});

const sum = sizes => Object.values(sizes).reduce((a, b) => a + b, 0);
export const SIGNED_SIZE = sum(FIELDS); // 2041
export const PAYMENT_SIZE = SIGNED_SIZE + sum(SIGNATURES); // 13206

// --- bytes ---------------------------------------------------------------

export const text = value => new TextEncoder().encode(value);

export function concat(...parts) {
  const all = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  return all;
}

export const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

// A whole number as `length` bytes, most significant byte leading (big-endian).
export function fromNumber(value, length) {
  const number = BigInt(value);
  if (number < 0n || number >= 1n << BigInt(8 * length)) throw new RangeError('This number is too big or below zero.');
  const out = new Uint8Array(length);
  let rest = number;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return out;
}

export function toNumber(bytes) {
  let number = 0n;
  for (const byte of bytes) number = (number << 8n) | BigInt(byte);
  return number;
}

// --- addresses -----------------------------------------------------------

// 32 bytes, written as 0x and 64 lowercase hex digits.
export const encodeAddress = bytes => `0x${toHex(bytes)}`;

export function decodeAddress(address) {
  if (typeof address !== 'string' || !/^0x[0-9a-f]{64}$/.test(address)) {
    throw new TypeError('A Nostro address is 0x and 64 lowercase hex digits.');
  }
  return Uint8Array.from(address.slice(2).match(/../g), pair => parseInt(pair, 16));
}

// The address is the fingerprint of both public keys.
export const addressOf = (latticeKey, hashKey) => encodeAddress(sha256(concat(text('Nostro address v1\n'), latticeKey, hashKey)));

// --- keys ----------------------------------------------------------------

const randomBytes = length => webcrypto.getRandomValues(new Uint8Array(length));

// Fresh keys from random seeds. The seeds and secret keys are never written to disk.
export function createKeys(
  latticeSeed = randomBytes(ml_dsa65.lengths.seed),
  hashSeed = randomBytes(slh_dsa_sha2_128s.lengths.seed),
) {
  return { lattice: ml_dsa65.keygen(latticeSeed), hash: slh_dsa_sha2_128s.keygen(hashSeed) };
}

export const keysAddress = keys => addressOf(keys.lattice.publicKey, keys.hash.publicKey);

// --- signing -------------------------------------------------------------

// What both signatures cover. The label and network name stop a signature being reused elsewhere.
export const message = (signed, networkName) => concat(text(`${LABEL}\n${networkName}\n`), signed);

export function signPayment(keys, { to, amount, fee, nonce }, networkName) {
  if (BigInt(amount) <= 0n) throw new RangeError('The amount must be more than zero.');
  const signed = concat(
    [VERSION],
    keys.lattice.publicKey,
    keys.hash.publicKey,
    decodeAddress(to),
    fromNumber(amount, FIELDS.amount),
    fromNumber(fee, FIELDS.fee),
    fromNumber(nonce, FIELDS.nonce),
  );
  if (signed.length !== SIGNED_SIZE) throw new Error('The signed part has the wrong size.');
  const covered = message(signed, networkName);
  return concat(
    signed,
    ml_dsa65.sign(covered, keys.lattice.secretKey),
    slh_dsa_sha2_128s.sign(covered, keys.hash.secretKey),
  );
}

// --- reading and checking ------------------------------------------------

export function decodePayment(bytes) {
  if (bytes.length !== PAYMENT_SIZE) throw new RangeError(`A payment is exactly ${PAYMENT_SIZE} bytes.`);
  if (bytes[0] !== VERSION) throw new RangeError('This payment has an unknown version.');
  const part = {};
  let at = 0;
  for (const [name, size] of Object.entries({ ...FIELDS, ...SIGNATURES })) part[name] = bytes.subarray(at, (at += size));
  return {
    bytes,
    version: bytes[0],
    from: addressOf(part.latticeKey, part.hashKey),
    to: encodeAddress(part.to),
    amount: toNumber(part.amount),
    fee: toNumber(part.fee),
    nonce: toNumber(part.nonce),
    latticeKey: part.latticeKey,
    hashKey: part.hashKey,
    latticeSignature: part.latticeSignature,
    hashSignature: part.hashSignature,
  };
}

const valid = check => {
  try {
    return check() === true;
  } catch {
    return false; // the library throws on some malformed inputs
  }
};
const covers = (payment, networkName) => message(payment.bytes.subarray(0, SIGNED_SIZE), networkName);

export const checkLattice = (payment, networkName) =>
  valid(() => ml_dsa65.verify(payment.latticeSignature, covers(payment, networkName), payment.latticeKey));

export const checkHash = (payment, networkName) =>
  valid(() => slh_dsa_sha2_128s.verify(payment.hashSignature, covers(payment, networkName), payment.hashKey));

// Accepted when both signatures are valid. Anything else is refused.
export function checkPayment(bytes, networkName) {
  const payment = decodePayment(bytes);
  if (payment.amount === 0n) return { lattice: false, hash: false, accepted: false };
  const lattice = checkLattice(payment, networkName);
  const hash = checkHash(payment, networkName);
  return { lattice, hash, accepted: lattice && hash };
}

// A copy of `bytes` with one bit flipped.
export function flipBit(bytes, byteIndex, bit = 0) {
  const copy = Uint8Array.from(bytes);
  copy[byteIndex] ^= 1 << bit;
  return copy;
}

// Where each signature starts in the payment.
export const LATTICE_SIGNATURE_AT = SIGNED_SIZE;
export const HASH_SIGNATURE_AT = SIGNED_SIZE + SIGNATURES.latticeSignature;
