"use strict";

(function exposeNotesAutosaver(root, factory) {
  const NotesAutosaver = factory();
  if (typeof module === "object" && module.exports) module.exports = NotesAutosaver;
  if (root) root.NotesAutosaver = NotesAutosaver;
})(typeof globalThis === "object" ? globalThis : this, () => {
  return class NotesAutosaver {
    constructor(save, onState = () => {}, delay = 500) {
      this.save = save;
      this.onState = onState;
      this.delay = delay;
      this.notes = new Map();
    }

    get(key) {
      if (!this.notes.has(key)) this.notes.set(key, {
        content: "", version: 0, savedVersion: 0, state: "saved", error: null,
        timer: null, runner: null, requested: false
      });
      return this.notes.get(key);
    }

    seed(key, content) {
      const note = this.get(key);
      clearTimeout(note.timer);
      note.content = content;
      note.version++;
      note.savedVersion = note.version;
      note.state = "saved";
      note.error = null;
      note.requested = false;
      this.onState(key, "saved", null, content);
    }

    status(key) {
      const note = this.get(key);
      return { state: note.state, error: note.error, content: note.content };
    }

    edit(key, content) {
      const note = this.get(key);
      note.content = content;
      note.version++;
      note.error = null;
      this.setState(key, note, "unsaved", null, content);
      clearTimeout(note.timer);
      note.timer = setTimeout(() => {
        note.timer = null;
        note.requested = true;
        this.drain(key);
      }, this.delay);
    }

    async flush(key) {
      const note = this.get(key);
      clearTimeout(note.timer);
      note.timer = null;
      if (note.savedVersion === note.version && !note.runner) return true;
      note.requested = true;
      return this.drain(key);
    }

    retry(key) {
      const note = this.get(key);
      note.error = null;
      note.requested = true;
      this.setState(key, note, "unsaved", null, note.content);
      return this.drain(key);
    }

    forget(key) {
      const note = this.notes.get(key);
      if (!note) return;
      clearTimeout(note.timer);
      this.notes.delete(key);
    }

    setState(key, note, state, error, content) {
      note.state = state;
      note.error = error;
      this.onState(key, state, error, content);
    }

    async drain(key) {
      const note = this.get(key);
      if (note.runner) {
        await note.runner;
        if (note.requested && !note.error) return this.drain(key);
        return note.savedVersion === note.version;
      }
      if (!note.requested) return note.savedVersion === note.version;

      const runner = (async () => {
        while (note.requested) {
          note.requested = false;
          if (note.savedVersion === note.version) continue;
          const version = note.version;
          const content = note.content;
          this.setState(key, note, "saving", null, content);
          try {
            await this.save(key, content);
            note.savedVersion = version;
            if (note.version === version && !note.requested) this.setState(key, note, "saved", null, content);
            else this.setState(key, note, "unsaved", null, content);
          } catch (error) {
            this.setState(key, note, "failed", error, content);
            note.requested = false;
            return false;
          }
        }
        return note.savedVersion === note.version;
      })();
      note.runner = runner;
      try {
        return await runner;
      } finally {
        if (note.runner === runner) note.runner = null;
        if (note.requested && !note.error) void this.drain(key);
      }
    }
  };
});
