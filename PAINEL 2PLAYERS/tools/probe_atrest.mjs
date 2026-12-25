import { init } from './atrest.mjs';
try { console.log(JSON.stringify(init(process.env.TEMP + '/2p_atrest_test'))); } catch (e) { console.error('ERRO:', e.stack || e.message); }