#!/usr/bin/env node
// Signs a Nostro payment with both post-quantum signatures, then shows the checks refusing tampered copies.
// Usage: node proof.mjs [--json]
import { webcrypto } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import {
  FIELDS, SIGNATURES, SIGNED_SIZE, PAYMENT_SIZE, LATTICE_SIGNATURE_AT, HASH_SIGNATURE_AT,
  createKeys, keysAddress, encodeAddress, signPayment, checkPayment, flipBit, toHex,
} from './lib/payment.js';

export const NETWORK = 'testnet';
export const OTHER_NETWORK = 'mainnet';

// Runs every step and says what was expected and what happened.
export function runProof() {
  const keys = createKeys();
  const from = keysAddress(keys);
  const to = encodeAddress(webcrypto.getRandomValues(new Uint8Array(32)));
  const details = { to, amount: 1000n, fee: 10n, nonce: 0n };
  const payment = signPayment(keys, details, NETWORK);

  // Flip the lowest bit of the middle byte of each signature.
  const latticeFlip = LATTICE_SIGNATURE_AT + Math.floor(SIGNATURES.latticeSignature / 2);
  const hashFlip = HASH_SIGNATURE_AT + Math.floor(SIGNATURES.hashSignature / 2);

  const cases = [
    { name: 'untouched payment', bytes: payment, network: NETWORK, expect: { lattice: true, hash: true, accepted: true } },
    { name: '1 bit flipped in the ML-DSA signature', bytes: flipBit(payment, latticeFlip), network: NETWORK, flippedByte: latticeFlip, expect: { lattice: false, hash: true, accepted: false } },
    { name: '1 bit flipped in the SLH-DSA signature', bytes: flipBit(payment, hashFlip), network: NETWORK, flippedByte: hashFlip, expect: { lattice: true, hash: false, accepted: false } },
    { name: `checked as a ${OTHER_NETWORK} payment`, bytes: payment, network: OTHER_NETWORK, expect: { lattice: false, hash: false, accepted: false } },
  ];

  const checks = cases.map(({ name, bytes, network, expect, flippedByte }) => {
    const got = checkPayment(bytes, network);
    const pass = got.lattice === expect.lattice && got.hash === expect.hash && got.accepted === expect.accepted;
    return { name, network, ...(flippedByte === undefined ? {} : { flippedByte }), expected: expect, result: got, pass };
  });

  const sizes = {
    signed: SIGNED_SIZE,
    latticeSignature: SIGNATURES.latticeSignature,
    hashSignature: SIGNATURES.hashSignature,
    total: payment.length,
  };
  const sizesOk = payment.length === PAYMENT_SIZE && SIGNED_SIZE === 2041 && PAYMENT_SIZE === 13206 &&
    FIELDS.latticeKey === 1952 && FIELDS.hashKey === 32 &&
    SIGNATURES.latticeSignature === 3309 && SIGNATURES.hashSignature === 7856;

  return {
    network: NETWORK,
    from,
    to,
    amount: details.amount.toString(),
    fee: details.fee.toString(),
    nonce: details.nonce.toString(),
    fields: FIELDS,
    signatures: SIGNATURES,
    sizes,
    sizesOk,
    paymentStart: toHex(payment.subarray(0, 16)),
    checks,
    ok: sizesOk && checks.every(check => check.pass),
  };
}

const word = ok => (ok ? 'valid' : 'invalid');
const verdict = ok => (ok ? 'accepted' : 'refused');
const n = value => value.toLocaleString('en-GB');

export function formatReport(r) {
  const lines = [];
  const add = (line = '') => lines.push(line);
  add('Nostro payment proof');
  add('====================');
  add();
  add('Fresh keys made from random seeds (never saved to disk).');
  add(`  ML-DSA-65 public key         ${n(r.fields.latticeKey)} bytes  (lattice, FIPS 204)`);
  add(`  SLH-DSA-SHA2-128s public key ${n(r.fields.hashKey)} bytes  (hash-based, FIPS 205)`);
  add(`  Address  ${r.from}`);
  add();
  add(`Test payment on "${r.network}"`);
  add(`  To       ${r.to}`);
  add(`  Amount   ${r.amount}   Fee ${r.fee}   Nonce ${r.nonce}`);
  add();
  add('Sizes');
  add(`  Signed bytes        ${n(r.sizes.signed)}`);
  add(`  ML-DSA signature    ${n(r.signatures.latticeSignature)}`);
  add(`  SLH-DSA signature   ${n(r.signatures.hashSignature)}`);
  add(`  Payment in total    ${n(r.sizes.total)}   ${r.sizesOk ? 'as expected' : 'NOT AS EXPECTED'}`);
  add();
  add('Checks');
  r.checks.forEach((c, i) => {
    add(`  ${i + 1}. ${c.name}`);
    add(`     ML-DSA ${word(c.result.lattice)}, SLH-DSA ${word(c.result.hash)}  ->  ${verdict(c.result.accepted)}` +
      `${c.pass ? '' : `   (expected ${verdict(c.expected.accepted)}: FAIL)`}`);
  });
  add();
  if (!r.ok) add('Some expectations FAILED. See above.');
  add(`Tampered and replayed copies: ${r.checks.slice(1).every(c => !c.result.accepted) ? 'refused' : 'NOT ALL REFUSED'}`);
  add(`Untouched payment: ${verdict(r.checks[0].result.accepted)}`);
  return lines.join('\n');
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const report = runProof();
  if (process.argv.includes('--json')) {
    console.log(JSON.stringify(report, (key, value) => (typeof value === 'bigint' ? value.toString() : value), 2));
  } else {
    console.log(formatReport(report));
  }
  process.exitCode = report.ok ? 0 : 1;
}
