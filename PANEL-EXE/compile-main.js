const { app } = require('electron');
const bytenode = require('bytenode');
const fs = require('node:fs');
const path = require('node:path');
const JavaScriptObfuscator = require('javascript-obfuscator');

app.whenReady().then(async () => {
  try {
    const source = fs.readFileSync(path.join(__dirname, 'main.source.js'), 'utf8');
    const obfuscated = JavaScriptObfuscator.obfuscate(source, {
      target: 'node',
      compact: true,
      controlFlowFlattening: true,
      controlFlowFlatteningThreshold: 0.35,
      deadCodeInjection: false,
      debugProtection: false,
      disableConsoleOutput: false,
      identifierNamesGenerator: 'hexadecimal',
      log: false,
      numbersToExpressions: true,
      renameGlobals: false,
      selfDefending: false,
      simplify: true,
      sourceMap: false,
      splitStrings: true,
      splitStringsChunkLength: 6,
      stringArray: true,
      stringArrayCallsTransform: true,
      stringArrayCallsTransformThreshold: 0.5,
      stringArrayEncoding: ['base64', 'rc4'],
      stringArrayIndexShift: true,
      stringArrayRotate: true,
      stringArrayShuffle: true,
      stringArrayWrappersChainedCalls: true,
      stringArrayWrappersCount: 2,
      stringArrayWrappersParametersMaxCount: 4,
      stringArrayWrappersType: 'function',
      stringArrayThreshold: 1,
      transformObjectKeys: false,
      unicodeEscapeSequence: false,
    }).getObfuscatedCode();
    const obfFile = path.join(__dirname, 'main.obf.js');
    fs.writeFileSync(obfFile, obfuscated);
    await bytenode.compileFile({
      filename: obfFile,
      output: path.join(__dirname, 'main.jsc'),
      electronMain: true,
      electronPath: process.execPath,
      compress: true,
    });
    console.log('BYTENODE_OK obf=' + obfuscated.length);
    app.exit(0);
  } catch (error) {
    console.error('BYTENODE_FAIL', error && error.stack ? error.stack : String(error));
    app.exit(1);
  }
});
