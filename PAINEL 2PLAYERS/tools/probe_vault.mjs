import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import * as atrest from './atrest.mjs';
atrest.init(process.argv[2]);
const p = process.argv[2] + '/nexus.db.enc';
if (!fs.existsSync(p)) { console.log('sem enc'); process.exit(0); }
const buf = atrest.dec_buffer(fs.readFileSync(p));
const db = new DatabaseSync(':memory:');
db.deserialize(buf);
console.log('tenants:', db.prepare('SELECT id,name FROM tenants').all());
console.log('agents:', db.prepare('SELECT count(*) n FROM agents').get());