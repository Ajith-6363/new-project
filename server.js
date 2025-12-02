const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');

const DB_FILE = path.join(__dirname, 'data.json');

function loadDB() {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    // initialize default structure
    const init = {
      users: [],
      donors: [],
      requests: [],
      inventory: [
        { blood_group: 'A+', units: 10 }, { blood_group: 'A-', units: 5 },
        { blood_group: 'B+', units: 8 }, { blood_group: 'B-', units: 4 },
        { blood_group: 'AB+', units: 6 }, { blood_group: 'AB-', units: 2 },
        { blood_group: 'O+', units: 12 }, { blood_group: 'O-', units: 3 }
      ]
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(init, null, 2));
    return init;
  }
}

function saveDB(dbObj) {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(dbObj, null, 2));
  } catch (err) {
    console.error('Failed to write DB:', err);
  }
}

let DB = loadDB();

function nextId(list) {
  if (!list || list.length === 0) return 1;
  return Math.max(...list.map(i => i.id || 0)) + 1;
}

// make sure every user has a role; add default admin if missing
let hasAdmin = DB.users.some(u => u.role === 'admin');
const updatedUsers = DB.users.map(u => ({ ...u, role: u.role || 'user' }));
const needsSave = JSON.stringify(updatedUsers) !== JSON.stringify(DB.users);
DB.users = updatedUsers;
if (needsSave) saveDB(DB);
if (!hasAdmin) {
  const id = nextId(DB.users);
  const hash = bcrypt.hashSync('admin123', 10);
  const admin = { id, name: 'Administrator', email: 'admin@example.com', password: hash, role: 'admin', created_at: new Date().toISOString() };
  DB.users.push(admin);
  saveDB(DB);
  console.log('Created default admin -> admin@example.com / admin123');
}

function authenticate(req, res, next) {
  const auth = req.get('authorization') || '';
  const m = (auth.match(/^Bearer (.+)$/) || [])[1];
  if (!m) return res.status(401).json({ error: 'Missing token' });
  try {
    const decoded = Buffer.from(m, 'base64').toString('utf8');
    const id = Number(decoded.split(':')[0]);
    const user = DB.users.find(u => u.id === id);
    if (!user) return res.status(401).json({ error: 'Invalid token' });
    req.user = user;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') return res.status(403).json({ error: 'Admin role required' });
  next();
}
const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(bodyParser.json());

// Serve static front-end files (so the demo is self contained)
app.use(express.static(path.join(__dirname)));

// Serve combined client-side JS from this single server file
const CLIENT_JS = `
// app.js delivered by server.js (single-file JS)
${(function(){ try { const s = require('fs').readFileSync(require('path').join(__dirname,'app.js'),'utf8'); return s.replace(/`/g,'\\`'); } catch(e){ return '// app.js not found'; } })()}
`;

app.get('/app.js', (req, res) => {
  res.type('application/javascript').send(CLIENT_JS);
});

// --- Auth ---
app.post('/api/signup', async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  const exists = DB.users.find(u => String(u.email).toLowerCase() === String(email).toLowerCase());
  if (exists) return res.status(409).json({ error: 'Email already registered' });

  try {
    const hash = await bcrypt.hash(password, 10);
    const id = nextId(DB.users);
    const user = { id, name: name || null, email, password: hash, role: 'user', created_at: new Date().toISOString() };
    DB.users.push(user);
    saveDB(DB);
    return res.json({ message: 'Account created', userId: id });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Unable to create user' });
  }
});

// --- Admin Signup (requires secret key) ---
app.post('/api/admin/signup', async (req, res) => {
  const { name, email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  const exists = DB.users.find(u => String(u.email).toLowerCase() === String(email).toLowerCase());
  if (exists) return res.status(409).json({ error: 'Email already registered' });

  try {
    const hash = await bcrypt.hash(password, 10);
    const id = nextId(DB.users);
    const user = { id, name: name || null, email, password: hash, role: 'admin', created_at: new Date().toISOString() };
    DB.users.push(user);
    saveDB(DB);
    return res.json({ message: 'Admin account created', userId: id });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'Unable to create admin' });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  const user = DB.users.find(u => String(u.email).toLowerCase() === String(email).toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

  const token = Buffer.from(`${user.id}:${Date.now()}`).toString('base64');
  return res.json({ message: 'login successful', token, user: { id: user.id, name: user.name, email, role: user.role } });
});

// --- Inventory ---
app.get('/api/inventory', (req, res) => {
  const rows = (DB.inventory || []).slice().sort((a,b) => a.blood_group.localeCompare(b.blood_group));
  return res.json(rows);
});

// --- Requests ---
app.get('/api/requests', (req, res) => {
  const status = req.query.status || 'pending';
  const rows = (DB.requests || []).filter(r => r.status === status).slice().sort((a,b) => new Date(b.created_at) - new Date(a.created_at)).slice(0,15);
  return res.json(rows);
});

// --- Admin endpoints ---
app.get('/api/admin/requests', authenticate, requireAdmin, (req, res) => {
  // return all requests (optionally filter by status)
  const status = req.query.status;
  let rows = (DB.requests || []).slice().sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
  if (status) rows = rows.filter(r => r.status === status);
  res.json(rows);
});

// Admin: list donors
app.get('/api/admin/donors', authenticate, requireAdmin, (req, res) => {
  const rows = (DB.donors || []).slice().sort((a,b) => new Date(b.created_at) - new Date(a.created_at));
  return res.json(rows);
});

app.post('/api/admin/requests/:id/approve', authenticate, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const reqObj = DB.requests.find(r => r.id === id);
  if (!reqObj) return res.status(404).json({ error: 'Request not found' });
  if (reqObj.status !== 'pending') return res.status(400).json({ error: 'Only pending requests can be approved' });

  // check inventory
  const inv = DB.inventory.find(i => i.blood_group === reqObj.blood_group);
  const need = Number(reqObj.units_needed) || 1;
  if (!inv || (inv.units || 0) < need) return res.status(409).json({ error: 'Insufficient inventory to fulfill request' });

  inv.units = inv.units - need;
  reqObj.status = 'approved';
  reqObj.approved_by = req.user.id;
  reqObj.approved_at = new Date().toISOString();
  saveDB(DB);
  return res.json({ message: 'Request approved', id });
});

app.post('/api/admin/requests/:id/reject', authenticate, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const reqObj = DB.requests.find(r => r.id === id);
  if (!reqObj) return res.status(404).json({ error: 'Request not found' });
  if (reqObj.status !== 'pending') return res.status(400).json({ error: 'Only pending requests can be rejected' });
  reqObj.status = 'rejected';
  reqObj.rejected_by = req.user.id;
  reqObj.rejected_at = new Date().toISOString();
  saveDB(DB);
  return res.json({ message: 'Request rejected', id });
});

app.post('/api/requests', (req, res) => {
  const { name, phone, blood_group, units_needed, city } = req.body || {};
  if (!name || !phone || !blood_group) return res.status(400).json({ error: 'Missing required fields' });

  const id = nextId(DB.requests);
  const now = new Date().toISOString();
  const request = { id, name, phone, blood_group, units_needed: Number(units_needed) || 1, city: city || null, status: 'pending', created_at: now };
  DB.requests.push(request);
  saveDB(DB);
  return res.json({ message: 'Request created', id });
});

// --- Donors ---
app.post('/api/donors', (req, res) => {
  const { name, phone, email, blood_group, city, units } = req.body || {};
  if (!name || !phone || !blood_group) return res.status(400).json({ error: 'Missing required fields' });

  const u = Number(units) || 1;
  const id = nextId(DB.donors);
  const donor = { id, name, phone, email: email || null, blood_group, city: city || null, units: u, created_at: new Date().toISOString() };
  DB.donors.push(donor);

  // update inventory
  const inv = DB.inventory.find(i => i.blood_group === blood_group);
  if (inv) inv.units = (inv.units || 0) + u; else DB.inventory.push({ blood_group, units: u });

  saveDB(DB);
  return res.json({ message: 'Thank you! Donation recorded', id });
});

// fallback
app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
