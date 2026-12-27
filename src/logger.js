'use strict';

const path = require('node:path');
const { Worker } = require('node:worker_threads');

const LOGGER_TIMEOUT_MS = 15000;

/**
 * Run the legacy Kolenv environment logger on `source`.
 * Resolves with the recorded Luau output, rejects with a clear error.
 * The work happens in a worker thread (WASM sandbox, virtual FS only)
 * and is terminated after LOGGER_TIMEOUT_MS.
 */
function runLogger(source) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(path.join(__dirname, 'logger-worker.js'), {
      workerData: { source },
      resourceLimits: { maxOldGenerationSizeMb: 256 },
    });
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new Error(`Logger timed out after ${LOGGER_TIMEOUT_MS / 1000}s.`));
    }, LOGGER_TIMEOUT_MS);
    worker.once('message', (message) => {
      clearTimeout(timer);
      worker.terminate();
      if (message.ok) resolve(message.output);
      else reject(new Error(message.error));
    });
    worker.once('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

module.exports = { runLogger, LOGGER_TIMEOUT_MS };
