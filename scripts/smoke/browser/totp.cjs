'use strict';

const { createHmac } = require('node:crypto');
const { setTimeout } = require('node:timers/promises');

const periodMs = 30_000;

// Google Authenticator defaults used by Magento: SHA-1, six digits, 30 seconds.
function totp(secret, timestamp) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(timestamp / periodMs)));
    const digest = createHmac('sha1', secret).update(counter).digest();
    const offset = digest[digest.length - 1] & 15;
    const value = digest.readUInt32BE(offset) & 0x7fffffff;
    return String(value % 1_000_000).padStart(6, '0');
}

async function currentTotp(secret) {
    const remaining = periodMs - Date.now() % periodMs;
    if (remaining < 5_000) await setTimeout(remaining + 100);
    return totp(secret, Date.now());
}

module.exports = { currentTotp, totp };
