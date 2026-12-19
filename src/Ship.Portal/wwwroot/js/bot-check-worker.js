// SHIP's bot check, solved off the page's main thread: finds a counter so that SHA-256(nonce || counter) starts with
// `difficulty` zero bits. The nonce is 16 bytes and the counter 8 bytes big-endian, so the message is always one 64-byte
// block and SHA-256 is written out for that case only: the first four rounds (the nonce) are worked out once, and only
// the first word of the hash is finished. Messages: { nonce: [16 numbers], difficulty } in; { progress: tried } every
// so often, then { counter: "123" } (decimal) or { error } out.
'use strict';

const K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const H = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);

// Finds the counter; `report(tried)` is called every 16384 tries. Returns the counter as a decimal string.
const solve = (nonce, difficulty, report) => {
  const w = new Int32Array(64);
  for (let i = 0; i < 4; i++) {
    w[i] = (nonce[i * 4] << 24) | (nonce[i * 4 + 1] << 16) | (nonce[i * 4 + 2] << 8) | nonce[i * 4 + 3];
  }

  w[6] = 0x80000000 | 0;
  w[15] = 24 * 8;

  // Rounds 0 to 3 only read the nonce words.
  let a0 = H[0], b0 = H[1], c0 = H[2], d0 = H[3], e0 = H[4], f0 = H[5], g0 = H[6], h0 = H[7];
  for (let i = 0; i < 4; i++) {
    const t1 = (h0 + (((e0 >>> 6) | (e0 << 26)) ^ ((e0 >>> 11) | (e0 << 21)) ^ ((e0 >>> 25) | (e0 << 7))) + ((e0 & f0) ^ (~e0 & g0)) + K[i] + w[i]) | 0;
    const t2 = ((((a0 >>> 2) | (a0 << 30)) ^ ((a0 >>> 13) | (a0 << 19)) ^ ((a0 >>> 22) | (a0 << 10))) + ((a0 & b0) ^ (a0 & c0) ^ (b0 & c0))) | 0;
    h0 = g0; g0 = f0; f0 = e0; e0 = (d0 + t1) | 0; d0 = c0; c0 = b0; b0 = a0; a0 = (t1 + t2) | 0;
  }

  const first = H[0];
  let high = 0;
  let low = 0;
  let tried = 0;
  for (;;) {
    w[4] = high;
    w[5] = low;
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      w[i] = (w[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7] +
        (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
    }

    let a = a0, b = b0, c = c0, d = d0, e = e0, f = f0, g = g0, h = h0;
    for (let i = 4; i < 64; i++) {
      const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + w[i]) | 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }

    if (Math.clz32((first + a) | 0) >= difficulty) {
      return ((BigInt(high >>> 0) << 32n) | BigInt(low >>> 0)).toString();
    }

    low = (low + 1) | 0;
    if (low === 0) {
      high = (high + 1) | 0;
    }

    if ((++tried & 0x3fff) === 0) {
      report(tried);
    }
  }
};

if (typeof self !== 'undefined' && typeof self.postMessage === 'function') {
  self.onmessage = (event) => {
    const { nonce, difficulty } = event.data || {};
    if (!Array.isArray(nonce) || nonce.length !== 16 || !Number.isInteger(difficulty) || difficulty < 1 || difficulty > 32) {
      self.postMessage({ error: 'bad challenge' });
      return;
    }

    self.postMessage({ counter: solve(nonce, difficulty, (tried) => self.postMessage({ progress: tried })) });
  };
}
