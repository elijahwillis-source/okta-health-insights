// Logic tests for the slide-out panel (public/drawer-core.js), with a pretend panel instead of a page, plus guards on the page. No servers.   node test/drawer-unit.js
const fs = require("fs"), path = require("path"), D = require("../public/drawer-core.js");
let pass = 0, fail = 0; const ok = (n, c, x) => { console.log((c ? "PASS  " : "FAIL  ") + n + (!c && x !== undefined ? "  (" + JSON.stringify(x) + ")" : "")); c ? pass++ : fail++; };
// a pretend panel: remembers what it was told to show, and what happened in which order
function setup(more) {
  const seen = { shown: null, open: false, log: [] }, data = { sam: "two errors", jo: "one error" };
  const drawer = D.create({ show(x) { seen.log.push((x.fresh ? "open " : "update ") + x.body); seen.shown = Object.assign({}, seen.shown, Object.fromEntries(Object.entries(x).filter(([, v]) => v != null))); seen.open = true; }, hide(was) { seen.log.push("hide"); seen.open = false; seen.was = was; } });
  drawer.register("person", Object.assign({ content: k => data[k] ? { title: k + "@example.com", sub: "person", body: data[k] } : null, gone: "no longer here", redraw() { seen.log.push("list"); drawer.refresh("person"); } }, more));
  drawer.register("app", { content: k => ({ title: k, sub: "", body: "about " + k }), redraw() { seen.log.push("apps"); } });
  return { drawer, seen, data };
}

console.log("--- opening, swapping, closing ---");
{ const { drawer, seen } = setup(); ok("closed at the start", !drawer.isOpen() && !drawer.isOpen("person") && !drawer.isOpen("person", "sam"));
  drawer.open("person", "sam"); ok("open shows the item and draws its list again, so its row is marked", seen.open && seen.shown.title === "sam@example.com" && seen.shown.body === "two errors" && seen.log.includes("list"), seen);
  ok("it knows what is open: anything, this kind, this item", drawer.isOpen() && drawer.isOpen("person") && drawer.isOpen("person", "sam") && !drawer.isOpen("person", "jo") && !drawer.isOpen("app"));
  drawer.open("person", "jo"); ok("another item swaps it, without closing", seen.open && seen.shown.title === "jo@example.com" && !seen.log.includes("hide") && drawer.isOpen("person", "jo"));
  seen.log.length = 0; drawer.open("person", "jo"); ok("the same item again closes it, and the list is drawn without the mark", !seen.open && !drawer.isOpen() && seen.log.join() === "list,hide", seen.log);
  ok("... and the page is told what was open, once the list is there, so it can go back to that row", JSON.stringify(seen.was) === '{"kind":"person","key":"jo"}', seen.was); }
{ const { drawer, seen } = setup(); drawer.close(); ok("closing when nothing is open does nothing", seen.log.length === 0);
  drawer.open("person", "sam"); seen.log.length = 0; drawer.open("app", "Box"); ok("an item of another kind swaps it, and both lists are drawn: one loses its mark, one gets it", drawer.isOpen("app", "Box") && !drawer.isOpen("person") && seen.log.includes("list") && seen.log.includes("apps"), seen.log); }
{ const { drawer, seen } = setup(); drawer.show("app", "Box", { drawn: true }); ok("a list that is being drawn right now can open an item without being drawn twice", seen.open && !seen.log.includes("apps"));
  drawer.show("app", "Box", { drawn: true }); ok("... and show never closes, unlike a click on a row", drawer.isOpen("app", "Box")); }
{ const first = []; const { drawer } = setup({ opened: k => first.push(k) }); drawer.open("person", "sam"); drawer.refresh("person"); drawer.open("person", "jo"); ok("a kind can do something once each time an item opens (load it, explain it)", first.join() === "sam,jo", first);
  drawer.reload("person"); drawer.reload("app"); ok("... and again when its data was thrown away", first.join() === "sam,jo,jo", first); }

console.log("\n--- keeping it fresh ---");
{ const { drawer, seen, data } = setup(); drawer.open("person", "sam"); data.sam = "three errors"; seen.log.length = 0; drawer.refresh("person"); ok("new data reaches the open item", seen.shown.body === "three errors" && seen.log.join() === "update three errors", seen.log);
  seen.log.length = 0; drawer.refresh("app"); drawer.refresh("person", "jo"); ok("news about another kind, or another item, changes nothing (a slow answer never lands in the wrong panel)", seen.log.length === 0, seen.log);
  drawer.close(); seen.log.length = 0; drawer.refresh("person"); ok("nothing is refreshed when it is closed", seen.log.length === 0);
  drawer.open("person", "sam"); delete data.sam; drawer.refresh("person"); ok("an item that is gone: the panel stays, and says so", seen.open && seen.shown.body.includes("no longer here") && drawer.isOpen("person", "sam"), seen.shown);
  ok("... under its own name, with nothing old left next to it", seen.shown.title === "sam@example.com" && seen.shown.sub === "", seen.shown); }

console.log("\n--- buttons in it ---");
{ const got = [], { drawer } = setup({ click: (ev, k) => got.push(ev + ":" + k) }); drawer.click("early"); drawer.open("person", "sam"); drawer.click("press"); drawer.open("app", "Box"); drawer.click("other"); ok("a click inside goes to the kind that is open, with the item it is about", got.join() === "press:sam", got); }
{ const { drawer } = setup(); let e = null; try { drawer.open("nope", "x"); } catch (err) { e = err; } ok("a kind nobody registered is a mistake, said plainly", e && /nope/.test(e.message)); }

console.log("\n--- one place for the panel ---");
{ const html = fs.readFileSync(path.join(__dirname, "../public/index.html"), "utf8"), page = html.match(/<script>([\s\S]*)<\/script>/)[1], file = fs.readFileSync(path.join(__dirname, "../public/drawer-core.js"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  ok("the page loads it", /<script src="drawer-core.js"><\/script>/.test(html));
  ok("what is open is known in one place only (no S.idKind / S.idKey in the page)", !/idKind|idKey/.test(page));
  ok("only the panel's own few lines touch what is in it: everything else changes what is known, then calls refresh", (page.match(/#idBody/g) || []).length === 1 && (page.match(/#idTitle/g) || []).length === 1);
  ok("one click listener on the panel, not one per kind", (page.match(/\$\("#itemDrawer"\)\.addEventListener\("click"/g) || []).length === 1);
  ok("every list makes its rows the same way, and one listener opens them all (mouse and keyboard)", (page.match(/class="urow/g) || []).length === 1 && (page.match(/drawer\.open\(/g) || []).length === 2 && !/data-(?:gk|dk|secspray|seccomp|u)=/.test(page), [page.match(/class="urow/g), page.match(/drawer\.open\(/g)]);
  for (const k of ["user", "app", "device", "spray", "compromise"]) ok("'" + k + "' is registered", page.includes('drawer.register("' + k + '"'));
  ok("drawer-core.js has no page, network or storage of its own", !/\bS\.|\bdocument\.|\bwindow\.|fetch\(|localStorage/.test(file)); }

console.log("\n" + pass + " passed, " + fail + " failed"); process.exit(fail ? 1 : 0);
