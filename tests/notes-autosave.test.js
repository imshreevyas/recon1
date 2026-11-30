"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const NotesAutosaver = require("../web/notes-autosave.js");

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};

test("continuous typing debounces to one save and leaves the editor draft current", async () => {
  const writes = [], states = [];
  const autosaver = new NotesAutosaver(async (_key, text) => { writes.push(text); }, (_key, state) => states.push(state), 18);
  for (let i = 0; i < 8; i++) {
    autosaver.edit("target:note", `line ${i}`);
    await wait(3);
  }
  await wait(35);
  assert.deepEqual(writes, ["line 7"]);
  assert.equal(autosaver.status("target:note").content, "line 7");
  assert.equal(autosaver.status("target:note").state, "saved");
  assert.ok(states.includes("unsaved"));
  assert.ok(states.includes("saving"));
  assert.equal(states.at(-1), "saved");
});

test("slow saves serialize old and latest text without reporting the old response as saved", async () => {
  const gates = [deferred(), deferred()];
  const writes = [], states = [];
  let active = 0, maxActive = 0;
  const autosaver = new NotesAutosaver(async (_key, text) => {
    writes.push(text); active++; maxActive = Math.max(maxActive, active);
    try { await gates[writes.length - 1].promise; } finally { active--; }
  }, (_key, state) => states.push(state), 5);
  autosaver.edit("target:note", "older");
  const firstFlush = autosaver.flush("target:note");
  await wait(0);
  autosaver.edit("target:note", "newer");
  await wait(12);
  assert.deepEqual(writes, ["older"]);
  assert.equal(states.at(-1), "unsaved");
  gates[0].resolve();
  await wait(0);
  assert.deepEqual(writes, ["older", "newer"]);
  assert.notEqual(states.at(-1), "saved");
  gates[1].resolve();
  await firstFlush;
  assert.equal(maxActive, 1);
  assert.deepEqual(writes, ["older", "newer"]);
  assert.equal(states.at(-1), "saved");
  assert.equal(autosaver.status("target:note").content, "newer");
});

test("a failed save keeps its content and explicit retry can save it", async () => {
  const writes = [], states = [];
  let fail = true;
  const autosaver = new NotesAutosaver(async (_key, text) => {
    writes.push(text);
    if (fail) { fail = false; throw Error("temporary disk error"); }
  }, (_key, state) => states.push(state), 5);
  autosaver.edit("target:note", "keep this draft");
  const saved = await autosaver.flush("target:note");
  assert.equal(saved, false);
  assert.equal(autosaver.status("target:note").state, "failed");
  assert.equal(autosaver.status("target:note").content, "keep this draft");
  assert.equal(states.at(-1), "failed");
  assert.equal(await autosaver.retry("target:note"), true);
  assert.deepEqual(writes, ["keep this draft", "keep this draft"]);
  assert.equal(states.at(-1), "saved");
});
