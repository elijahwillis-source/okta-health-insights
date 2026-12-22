"use strict";
/*
 * One small JSON file in DATA_DIR that is read once at the start and written as things change. The outbox (outbox.js) and the memory of the two alert
 * engines (geo.js, alerts.js) are each one of these, so there is one way of saving: a moment after a change, to a temporary file that then takes the
 * real one's place (a crash halfway never leaves half a file), readable only by its owner.
 */
const fs = require("fs"), path = require("path");

// what: how the log names it. snapshot(): what to write.
function createStore({ dir, file, what, log, snapshot }) {
  const full = path.join(dir, file); let persistent = false, timer = null, dirty = false;
  try { fs.mkdirSync(dir, { recursive: true }); fs.accessSync(dir, fs.constants.W_OK); persistent = true; } catch { /* memory only: nothing survives a restart */ }

  function load() {
    try { return JSON.parse(fs.readFileSync(full, "utf8")) || {}; }
    catch (e) { if (e.code !== "ENOENT") log(what + ": the saved file could not be read, starting empty: " + e.message); return {}; }
  }
  function flush() {
    if (!persistent || !dirty) return; dirty = false; clearTimeout(timer); timer = null;
    try { const tmp = full + "." + process.pid + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(snapshot()), { mode: 0o600 }); fs.renameSync(tmp, full); }
    catch (e) { persistent = false; log(what + ": could not save (" + e.message + "); it will not survive a restart."); }
  }
  const save = () => { dirty = true; if (!timer) { timer = setTimeout(flush, 1500); if (timer.unref) timer.unref(); } };
  return { load, save, flush, saveNow() { dirty = true; flush(); }, persistent: () => persistent };
}
module.exports = { createStore };
