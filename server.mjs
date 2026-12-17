import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const ROOT = path.dirname(new URL(import.meta.url).pathname.replace(/^\/(?:C:)/, 'C:').replaceAll('/', path.sep));
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'kira.sqlite');
const PORT = Number(process.env.PORT || 3000);
const sessions = new Map();

await mkdir(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE COLLATE NOCASE, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 140), priority TEXT NOT NULL DEFAULT 'normal' CHECK(priority IN ('low','normal','focus')), due_date TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0, completed_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS tasks_user_created ON tasks(user_id, created_at DESC);`);

const json = (res, status, body) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(body)); };
const parseCookies = (req) => Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map((part) => { const [key, ...value] = part.trim().split('='); return [key, decodeURIComponent(value.join('='))]; }));
const readBody = async (req) => { let raw = ''; for await (const chunk of req) raw += chunk; return raw ? JSON.parse(raw) : {}; };
const passwordHash = (password, salt = crypto.randomBytes(16).toString('hex')) => `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`;
const passwordMatches = (password, stored) => { const [salt, hash] = stored.split(':'); const candidate = crypto.scryptSync(password, salt, 64).toString('hex'); return crypto.timingSafeEqual(Buffer.from(candidate, 'hex'), Buffer.from(hash, 'hex')); };
const validUser = (value) => /^[a-z0-9_-]{3,24}$/i.test(value || '');
const validEmail = (value) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value || '');
const sessionCookie = (token) => `kira_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`;
const userFor = (req) => sessions.get(parseCookies(req).kira_session);
const requireUser = (req, res) => { const user = userFor(req); if (!user) json(res, 401, { error: 'Please log in to continue.' }); return user; };
const sendFile = async (res, file, type) => { try { const content = await readFile(file); res.writeHead(200, { 'Content-Type': type }); res.end(content); } catch { json(res, 404, { error: 'Not found' }); } };

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    if (req.method === 'GET' && url.pathname === '/') return sendFile(res, path.join(ROOT, 'index.html'), 'text/html; charset=utf-8');
    if (req.method === 'GET' && url.pathname === '/styles.css') return sendFile(res, path.join(ROOT, 'styles.css'), 'text/css; charset=utf-8');
    if (req.method === 'GET' && url.pathname === '/js/app.js') return sendFile(res, path.join(ROOT, 'js/app.js'), 'text/javascript; charset=utf-8');
    if (url.pathname === '/api/auth/register' && req.method === 'POST') {
      const { username, email, password } = await readBody(req);
      if (!validUser(username)) return json(res, 400, { error: 'Username must be 3–24 characters using letters, numbers, hyphens, or underscores.' });
      if (!validEmail(email)) return json(res, 400, { error: 'Enter a valid email address.' });
      if (typeof password !== 'string' || password.length < 8) return json(res, 400, { error: 'Password must be at least 8 characters.' });
      try { const result = db.prepare('INSERT INTO users (username,email,password_hash) VALUES (?,?,?) RETURNING id,username,email').get(username.trim(), email.trim().toLowerCase(), passwordHash(password)); const token = crypto.randomBytes(32).toString('hex'); sessions.set(token, result); res.setHeader('Set-Cookie', sessionCookie(token)); return json(res, 201, { user: result }); } catch (error) { return json(res, 409, { error: error.message.includes('email') ? 'That email is already registered.' : 'That username is already taken.' }); }
    }
    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      const { identity, password } = await readBody(req); const user = db.prepare('SELECT id,username,email,password_hash FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE').get(identity?.trim(), identity?.trim());
      if (!user || !passwordMatches(password || '', user.password_hash)) return json(res, 401, { error: 'That username/email or password is not recognised.' });
      delete user.password_hash; const token = crypto.randomBytes(32).toString('hex'); sessions.set(token, user); res.setHeader('Set-Cookie', sessionCookie(token)); return json(res, 200, { user });
    }
    if (url.pathname === '/api/auth/me' && req.method === 'GET') { const user = userFor(req); return user ? json(res, 200, { user }) : json(res, 401, { error: 'Not signed in.' }); }
    if (url.pathname === '/api/auth/logout' && req.method === 'POST') { const token = parseCookies(req).kira_session; sessions.delete(token); res.setHeader('Set-Cookie', 'kira_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0'); return json(res, 200, { ok: true }); }
    if (url.pathname === '/api/tasks' && req.method === 'GET') { const user = requireUser(req, res); if (!user) return; return json(res, 200, db.prepare('SELECT id,title,priority,due_date,completed,completed_at,created_at FROM tasks WHERE user_id = ? ORDER BY created_at DESC').all(user.id)); }
    if (url.pathname === '/api/tasks' && req.method === 'POST') { const user = requireUser(req, res); if (!user) return; const { title, priority = 'normal', due_date } = await readBody(req); if (!title?.trim() || title.length > 140) return json(res, 400, { error: 'Task titles must be 1–140 characters.' }); if (!['low','normal','focus'].includes(priority)) return json(res, 400, { error: 'Invalid priority.' }); const task = db.prepare('INSERT INTO tasks (user_id,title,priority,due_date) VALUES (?,?,?,?) RETURNING id,title,priority,due_date,completed,completed_at,created_at').get(user.id, title.trim(), priority, due_date || new Date().toISOString().slice(0,10)); return json(res, 201, task); }
    const taskMatch = url.pathname.match(/^\/api\/tasks\/(\d+)$/);
    if (taskMatch && req.method === 'PATCH') { const user = requireUser(req, res); if (!user) return; const { completed } = await readBody(req); const task = db.prepare('UPDATE tasks SET completed = ?, completed_at = ? WHERE id = ? AND user_id = ? RETURNING id,title,priority,due_date,completed,completed_at,created_at').get(completed ? 1 : 0, completed ? new Date().toISOString() : null, Number(taskMatch[1]), user.id); return task ? json(res, 200, task) : json(res, 404, { error: 'Task not found.' }); }
    if (taskMatch && req.method === 'DELETE') { const user = requireUser(req, res); if (!user) return; db.prepare('DELETE FROM tasks WHERE id = ? AND user_id = ?').run(Number(taskMatch[1]), user.id); return json(res, 200, { ok: true }); }
    if (req.method === 'GET') return sendFile(res, path.join(ROOT, url.pathname.replace(/^\//, '')), 'application/octet-stream');
    return json(res, 404, { error: 'Not found.' });
  } catch (error) { console.error(error); return json(res, 500, { error: 'Server error.' }); }
});

server.listen(PORT, () => console.log(`Kira running at http://localhost:${PORT}`));
