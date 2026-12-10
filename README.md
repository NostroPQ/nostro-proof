# nostro-proof

![Nostro: every payment carries two post-quantum signatures](assets/banner.jpg)

A short script that shows the core rule of [Nostro](https://nostro-5x7.pages.dev): a payment counts only when **both** of its signatures are
valid, one **ML-DSA-65** (lattices, FIPS 204) and one **SLH-DSA-SHA2-128s** (hashes, FIPS 205).

It runs on your computer with Node.js 22 or later. No install, no network, nothing written to disk.

```sh
git clone https://github.com/NostroPQ/nostro-proof.git
cd nostro-proof
node proof.mjs          # readable report
node proof.mjs --json   # the same, for scripts
npm test                # the checks behind it
```

## What a run does

1. Makes a fresh key pair of each kind and prints the address they give.
2. Signs one test payment with both keys.
3. Checks it: both signatures hold, so it is accepted.
4. Changes one bit in the ML-DSA signature: refused.
5. Changes one bit in the SLH-DSA signature: refused.
6. Checks the untouched payment under another network name: refused, because the network name is part of what is
   signed.

The exit code is 0 only when every result is the expected one. SLH-DSA signing is slow on purpose, so a run takes a
few seconds.

## How it relates to the chain

`lib/payment.js` is a compact, self-contained version of the payment format, written to be read. The node's full
format lives in [nostro-chain](https://github.com/NostroPQ/nostro-chain); to check both signatures of a real testnet
payment in your browser, use the [Break it](https://nostro-5x7.pages.dev/proof) page, or `nostro tx <id>` in a terminal.

The maths comes from the audited [noble](https://paulmillr.com/noble/) libraries, copied into `vendor/` (see
THIRD-PARTY-NOTICES.md).

MIT licence · [@NostroPQ](https://x.com/NostroPQ) · nostropq@gmail.com
