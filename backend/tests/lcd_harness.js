// Runs the inline script of frontend/index.html against a stub DOM, fake fetch and fake clock.
//
//   node lcd_harness.js <path to index.html> <alert result>
//
// <alert result> is the HTTP status that POST /api/demo/alert answers with, or "network" for a
// request that fails before any answer. The harness reports what the LCD (#msg) shows right after
// pressing the first alert button (AUTH-DB), just before the 4 s mark and just after it.
"use strict";
const fs = require("fs");
const vm = require("vm");

const html = fs.readFileSync(process.argv[2], "utf8");
const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
const alertResult = process.argv[3];

let now = 1000000;
const timers = [];
function setTimer(fn, ms, repeat) {
  const timer = { fn: fn, at: now + ms, every: repeat ? ms : 0, dead: false };
  timers.push(timer);
  return timer;
}
function clearTimer(timer) { if (timer) { timer.dead = true; } }
function advance(ms) {
  const end = now + ms;
  for (;;) {
    const due = timers.filter(function (t) { return !t.dead && t.at <= end; })
      .sort(function (x, y) { return x.at - y.at; })[0];
    if (!due) { break; }
    now = due.at;
    if (due.every) { due.at += due.every; } else { due.dead = true; }
    due.fn();
  }
  now = end;
}
const settle = async function () { for (let i = 0; i < 20; i++) { await new Promise(setImmediate); } };

function makeElement() {
  const e = { children: [], listeners: {}, attrs: {}, className: "", hidden: false, value: "", disabled: false,
              title: "", type: "", data: "", own: "" };
  Object.defineProperty(e, "textContent", {
    get: function () { return e.own + e.children.map(function (c) { return c.textContent; }).join(""); },
    set: function (v) { e.own = String(v); e.children = []; }
  });
  Object.defineProperty(e, "lastChild", { get: function () { return e.children[e.children.length - 1] || null; } });
  e.appendChild = function (c) { e.children.push(c); return c; };
  e.addEventListener = function (name, fn) { e.listeners[name] = fn; };
  e.setAttribute = function (k, v) { e.attrs[k] = v; };
  e.getAttribute = function (k) { return k in e.attrs ? e.attrs[k] : null; };
  return e;
}
const byId = {};
const document = {
  getElementById: function (id) { return byId[id] || (byId[id] = makeElement()); },
  createElement: function () { return makeElement(); },
  createTextNode: function (text) { const n = makeElement(); n.own = String(text); return n; }
};

function reply(status, body) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status: status, json: function () { return Promise.resolve(body); } });
}
const calls = [];
function fetchStub(path, opts) {
  const method = (opts && opts.method) || "GET";
  calls.push(method + " " + path);
  if (path === "/readyz") { return reply(200, { dry_run: true, demo_mode: true }); }
  if (path === "/api/demo/alert") {
    return alertResult === "network" ? Promise.reject(new TypeError("failed to fetch"))
                                     : reply(Number(alertResult), { incident_id: "00000000-0000-4000-8000-000000000001" });
  }
  return reply(200, []);
}
function FakeDate() { return { toTimeString: function () { return "00:00:00 GMT"; } }; }
FakeDate.now = function () { return now; };

const context = {
  document: document, window: {}, fetch: fetchStub, Date: FakeDate, console: console,
  setTimeout: function (fn, ms) { return setTimer(fn, ms, false); },
  setInterval: function (fn, ms) { return setTimer(fn, ms, true); },
  clearTimeout: clearTimer, clearInterval: clearTimer
};

(async function () {
  vm.runInNewContext(script, context);
  await settle();
  const button = byId.alerts.children[0];   // AUTH-DB
  button.listeners.click();
  await settle();
  const result = { label: button.textContent, afterClick: byId.msg.textContent };
  for (let t = 0; t < 3900; t += 100) { advance(100); await settle(); }
  result.before4s = byId.msg.textContent;
  for (let t = 0; t < 200; t += 100) { advance(100); await settle(); }
  result.after4s = byId.msg.textContent;
  result.alertPosts = calls.filter(function (c) { return c === "POST /api/demo/alert"; }).length;
  console.log(JSON.stringify(result));
})();
