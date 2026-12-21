
import http from "node:http";

import express from "express";
import session from "express-session";
import crypto from "node:crypto";

// Bounded storage.
//
// Every reviewer visit opens a fresh browser context, so it arrives with a new
// session id and leaves a permanent entry behind in both the notes map and
// express-session's default MemoryStore. Neither store ever evicted anything,
// so a long event grew the vault by a few MB per solve until it was OOM-killed.
//
// Entries are now dropped by idle TTL, by count, and by total size. The caps
// are deliberately far above what one solve needs (a few hundred notes, ~1-5
// MB) so that normal play never reaches them. Eviction is least-recently-used
// across sessions and never removes individual notes from a surviving session:
// the reviewer's note is written first, so dropping the oldest note inside a
// session would discard exactly the one that matters.
const SESSION_TTL_MS = 30 * 60 * 1000;
const MAX_SESSIONS = 1000;
const MAX_TOTAL_CHARS = 64 * 1024 * 1024;
const MAX_NOTES_PER_SESSION = 20000;
const MAX_CHARS_PER_SESSION = 20 * 1024 * 1024;

const db = new Map(); // sid -> { notes: string[], chars: number, seen: number }
let totalChars = 0;

const dropSession = (sid) => {
  const entry = db.get(sid);
  if (!entry) return;
  totalChars -= entry.chars;
  db.delete(sid);
};

// Map iterates in insertion order and every touch re-inserts, so the oldest
// entry is always first and the TTL scan can stop at the first live one.
const reapNotes = () => {
  const cutoff = Date.now() - SESSION_TTL_MS;
  for (const [sid, entry] of db) {
    if (entry.seen > cutoff) break;
    dropSession(sid);
  }
  while (db.size > MAX_SESSIONS || totalChars > MAX_TOTAL_CHARS) {
    const oldest = db.keys().next();
    if (oldest.done) break;
    dropSession(oldest.value);
  }
};

const touch = (sid) => {
  let entry = db.get(sid);
  if (entry) db.delete(sid);
  else entry = { notes: [], chars: 0, seen: 0 };
  entry.seen = Date.now();
  db.set(sid, entry);
  // Reap on every touch, not just on write: a flood of cookieless GETs creates
  // a session apiece, and waiting for the timer leaves a 60s window to grow in.
  // This is amortised O(1) -- the TTL scan stops at the first live entry and
  // the trim loop only runs when a cap is already exceeded.
  reapNotes();
  return entry;
};

const getNotes = (id) => touch(id).notes;

const addNote = (id, note) => {
  const entry = touch(id);
  if (entry.notes.length >= MAX_NOTES_PER_SESSION) return;
  if (entry.chars + note.length > MAX_CHARS_PER_SESSION) return;
  entry.notes.push(note);
  entry.chars += note.length;
  totalChars += note.length;
  reapNotes();
};

// The default MemoryStore keeps every session for the lifetime of the process.
// This one applies the same TTL and LRU bound as the notes map above.
class BoundedStore extends session.Store {
  constructor() {
    super();
    this.map = new Map();
  }

  reap() {
    const cutoff = Date.now() - SESSION_TTL_MS;
    for (const [sid, record] of this.map) {
      if (record.seen > cutoff) break;
      this.map.delete(sid);
    }
    while (this.map.size > MAX_SESSIONS) {
      const oldest = this.map.keys().next();
      if (oldest.done) break;
      this.map.delete(oldest.value);
    }
  }

  #bump(sid, record) {
    record.seen = Date.now();
    this.map.delete(sid);
    this.map.set(sid, record);
  }

  get(sid, done) {
    const record = this.map.get(sid);
    if (!record) return process.nextTick(() => done(null, null));
    this.#bump(sid, record);
    let parsed = null;
    try {
      parsed = JSON.parse(record.data);
    } catch (e) {
      return process.nextTick(() => done(e));
    }
    process.nextTick(() => done(null, parsed));
  }

  set(sid, value, done) {
    let data;
    try {
      data = JSON.stringify(value);
    } catch (e) {
      return process.nextTick(() => done(e));
    }
    this.map.delete(sid);
    this.map.set(sid, { data, seen: Date.now() });
    this.reap();
    process.nextTick(() => done(null));
  }

  destroy(sid, done) {
    this.map.delete(sid);
    process.nextTick(() => done(null));
  }

  touch(sid, value, done) {
    const record = this.map.get(sid);
    if (record) this.#bump(sid, record);
    process.nextTick(() => done(null));
  }
}

const store = new BoundedStore();

// An idle vault still needs to shed expired entries, so sweep on a timer as
// well as on write. unref() keeps this from holding the process open.
setInterval(() => {
  reapNotes();
  store.reap();
}, 60_000).unref();

const app = express()
  .set("view engine", "ejs")
  .use(express.urlencoded())
  .use(
    session({
      store,
      secret: crypto.randomBytes(16).toString("base64"),
      resave: false,
      saveUninitialized: true,
    })
  );

app.get("/", (req, res) => {
  const { query = "" } = req.query;
  const notes = getNotes(req.session.id).filter((note) => note.includes(query));
  res.render("index", { notes });
});

app.post("/new", (req, res) => {
  const note = String(req.body.note).slice(0, 1024);
  addNote(req.session.id, note);
  res.redirect("/");
});

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "vault",
    node: process.version,
    maxHeaderSize: http.maxHeaderSize,
    sessions: db.size,
    notesChars: totalChars,
  });
});

app.listen(3000, "0.0.0.0", () => {
  console.log(
    `[vault] listening on :3000 node=${process.version} ` +
      `maxHeaderSize=${http.maxHeaderSize} ` +
      `execArgv=${JSON.stringify(process.execArgv)}`
  );
});
