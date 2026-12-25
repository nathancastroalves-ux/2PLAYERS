// Gera main.jsc.enc compatível com guard/guard.cpp.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const key = Buffer.from('ebe8e4695993c0ddb21d25643cc06391e9734801d40d3cab404382de9de79fa8', 'hex');
const input = process.argv[2] || path.join(__dirname, 'main.jsc');
const output = process.argv[3] || path.join(__dirname, 'main.jsc.enc');
const plain = fs.readFileSync(input);
const iv = crypto.randomBytes(16);
const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
const magic = Buffer.from('2PJSC1\0\0', 'ascii');
if (magic.length !== 8) throw new Error('magic invalido');
const length = Buffer.alloc(4);
length.writeUInt32LE(ciphertext.length, 0);
const body = Buffer.concat([magic, iv, length, ciphertext]);
const mac = crypto.createHmac('sha256', key).update(body).digest();
fs.writeFileSync(output, Buffer.concat([body, mac]));
console.log('encrypted', plain.length, '->', output, 'cipher', ciphertext.length);
