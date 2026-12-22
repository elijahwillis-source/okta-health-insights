"use strict";
/*
 * One small JSON file in DATA_DIR that is read once at the start and written as things change. The outbox (outbox.js) and the memory of the two alert
 * engines (geo.js, alerts.js) are each one of these, so there is one way of saving: a moment after a change, to a temporary file that then takes the
 * real one's place (a crash halfway never leaves half a file), readable only by its owner.
 */
const fs = require("fs"), path = require("path");

// what: how the log names it. snapshot(): what to write.
function createStore({ dir, file, what, log, snapshot, retryMs = 30000 }) {
  const full = path.join(dir, file); let works = false, timer = null, dirty = false, told = false;
  try { fs.mkdirSync(dir, { recursive: true }); fs.accessSync(dir, fs.constants.W_OK); works = true; } catch { /* the first save says so, and keeps trying */ }

  function load() {
    try { return JSON.parse(fs.readFileSync(full, "utf8")) || {}; }
    catch (e) { if (e.code !== "ENOENT") log(what + ": the saved file could not be read, starting empty: " + e.message); return {}; }
  }
  const later = ms => { if (!timer) { timer = setTimeout(flush, ms); if (timer.unref) timer.unref(); } };
  // a save that fails is not given up: the change stays "dirty" and is tried again until the disk takes it. The log hears of it once, and once more when it works.
  function flush() {
    clearTimeout(timer); timer = null; if (!dirty) return;
    try {
      const tmp = full + "." + process.pid + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(snapshot()), { mode: 0o600 }); fs.renameSync(tmp, full);
      dirty = false; works = true; if (told) { told = false; log(what + ": saving works again."); }
    } catch (e) { works = false; if (!told) { told = true; log(what + ": could not save (" + e.message + "). Trying again every " + Math.round(retryMs / 1000) + " s; until then a restart would forget the latest changes."); } later(retryMs); }
  }
  return { load, flush, save() { dirty = true; later(1500); }, saveNow() { dirty = true; flush(); }, persistent: () => works };
}
module.exports = { createStore };
