"use strict";
/*
 * Sightline's slide-out panel, in one place: which ONE item it shows (a person, a Google app, a device, a security finding), and everything that is the
 * same whatever it shows: a click opens it, a click on another row swaps it, a click on the same row closes it, news reaches it while it is open, a slow
 * answer about something else never does, and the list behind it is drawn again so the right row is marked.
 *
 *   const drawer = SightlineDrawer.create(view)     the few lines that touch the page:
 *       show({ title, sub, body, fresh })           null = leave as it is; fresh = a different item than before
 *       hide({ kind, key })                         what was open; its list is already drawn without the mark
 *   drawer.register(kind, card)     one card per kind of item. To add a kind, register it and make its rows with the page's rowAttrs(kind, key):
 *                                   that is all, clicks and keys on the rows already work
 *       content(key)                { title, sub, body } to show for this item, or null when it is no longer there
 *       gone                        the sentence shown then
 *       redraw()                    draws the list again
 *       opened(key)                 optional: once each time an item opens (load it, explain it)
 *       click(ev, key)              optional: a click inside the panel
 *   drawer.open(kind, key)          a click on a row
 *   drawer.show(kind, key, opts)    the same, but never closes. { drawn: true } = called while the list is being drawn, so do not draw it again
 *   drawer.refresh(kind[, key])     this kind's data (or this item's) changed
 *   drawer.reload(kind)             this kind's data was thrown away: do for the open item what opening it does (load it again)
 *   drawer.isOpen([kind[, key]])    is anything / this kind / this item open?
 *   drawer.close(), drawer.click(ev)
 *
 * Pure: no page, no network, so test/drawer-unit.js runs it without a browser. test/browser/drawer-ui.js checks the real thing.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.SightlineDrawer = api;
})(typeof self !== "undefined" ? self : this, function () {
function create(view) {
  const cards = new Map(); let kind = null, key = null;       // what is open now
  const card = k => { const c = cards.get(k); if (!c) throw new Error("The panel has no kind called " + k); return c; };
  const isOpen = (k, id) => kind !== null && (k === undefined || k === kind) && (id === undefined || id === key);

  function draw(fresh) {
    const c = cards.get(kind).content(key);
    if (c) view.show({ title: c.title, sub: c.sub, body: c.body, fresh });
    else view.show({ title: fresh ? key : null, sub: "", body: '<div class="empty">' + (cards.get(kind).gone || "This is no longer in the loaded data.") + "</div>", fresh });
  }
  function show(k, id, opts) {
    const c = card(k), before = kind !== null && cards.get(kind);
    kind = k; key = id; draw(true);
    if (before && before.redraw !== c.redraw) before.redraw();
    if (!(opts && opts.drawn)) c.redraw();
    if (c.opened && isOpen(k, id)) c.opened(id);
  }
  function close() {
    if (kind === null) return;
    const c = cards.get(kind), was = { kind, key }; kind = key = null; c.redraw(); view.hide(was);
  }
  return {
    register: (k, c) => { cards.set(k, c); },
    open: (k, id) => (isOpen(k, id) ? close() : show(k, id)),
    show, close, isOpen,
    refresh: (k, id) => { if (isOpen(k, id)) draw(false); },
    reload: k => { if (isOpen(k) && cards.get(k).opened) cards.get(k).opened(key); },
    click: ev => { if (kind !== null && cards.get(kind).click) cards.get(kind).click(ev, key); },
  };
}
return { create };
});
