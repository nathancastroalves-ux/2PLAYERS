import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import * as atrest from './atrest.mjs';
import * as vault from './vault.mjs';
const dir = process.env.TEMP + '/2p_vault_direct';
fs.rmSync(dir, { recursive: true, force: true }); fs.mkdirSync(dir, { recursive: true });
atrest.init(dir);
const db = new DatabaseSync(':memory:');
db.exec('CREATE TABLE t(a TEXT)'); db.exec("INSERT INTO t VALUES ('x')");
try { console.log('gravou:', vault.gravar(db, dir)); } catch (e) { console.log('ERRO', e.stack); }
console.log(fs.readdirSync(dir));