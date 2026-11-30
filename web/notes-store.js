"use strict";

// Local file-backed notes adapter. Legacy browser notes are read-only until the
// user explicitly imports them; import leaves the browser copy as a backup.
window.reconNotesStore = (() => {
  const prefix = "recondeck.manual-notes.v1:";
  const pending = new Set();
  function readLegacy(targetId) {
    const raw = localStorage.getItem(prefix + (targetId || "workspace"));
    if (!raw) return null;
    const value = JSON.parse(raw);
    if (!Array.isArray(value.notes)) throw new Error("Saved notes have an unrecognized format.");
    const notes = value.notes.filter(note => note && typeof note.id === "string" && typeof note.name === "string" && typeof note.content === "string");
    if (notes.length !== value.notes.length) throw new Error("Saved notes could not be read completely.");
    return { activeId: String(value.activeId || ""), notes };
  }

  async function request(path, body) {
    if (body !== undefined && pending.has(path)) throw Error("This note action is already running.");
    if (body !== undefined) pending.add(path);
    try {
      const response = await fetch(path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw Error(data.error || `Local notes API returned HTTP ${response.status}`);
      return data;
    } finally { if (body !== undefined) pending.delete(path); }
  }
  const path = targetId => `/api/targets/${encodeURIComponent(targetId)}/notes`;
  return Object.freeze({
    readLegacy,
    list: targetId => request(path(targetId)),
    create: (targetId, note) => request(path(targetId), note),
    save: (targetId, noteId, content) => request(`${path(targetId)}/${encodeURIComponent(noteId)}/save`, { content }),
    rename: (targetId, noteId, name) => request(`${path(targetId)}/${encodeURIComponent(noteId)}/rename`, { name }),
    remove: (targetId, noteId) => request(`${path(targetId)}/${encodeURIComponent(noteId)}/delete`, { confirm: true }),
    importLegacy: (targetId, notes) => request(`${path(targetId)}/import`, { notes })
  });
})();
