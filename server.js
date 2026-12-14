import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cors from 'cors';
import dotenv from 'dotenv';
import User from './models/User.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET;
const ONLINE_WINDOW_MS = 90 * 1000;

if (!JWT_SECRET) {
  console.error('❌ JWT_SECRET is not set. Add it to your environment (Render > Environment).');
  process.exit(1);
}

// Frontend origin(s) allowed to call this API, e.g. https://your-site.netlify.app (comma-separated).
// Auth uses Authorization: Bearer <token>, so no cookies/credentials are needed.
const allowedOrigins = (process.env.CORS_ORIGIN || '*').split(',').map(o => o.trim()).filter(Boolean);

// Request hajmini 10kb bilan cheklash (DoS/spam himoyasi)
app.use(express.json({ limit: '10kb' }));
app.use(cors({
  origin: allowedOrigins.includes('*') ? true : allowedOrigins,
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.get('/', (_req, res) => res.json({ ok: true, service: 'circuitlab-api' }));
app.get('/healthz', (_req, res) => res.json({ ok: true }));

// MongoDB ulanishi va avtomatik Admin yaratish
const mongoUri = process.env.MONGODB_URI || process.env.MONGO_URI;
if (!mongoUri) console.error('❌ MONGODB_URI is not set.');
if (mongoUri) {
  mongoose.connect(mongoUri)
    .then(async () => {
      console.log('✅ Connected to MongoDB!');
      const adminEmail = (process.env.ADMIN_EMAIL || 'admin@gmail.com').toLowerCase();
      const existingAdmin = await User.findOne({ email: adminEmail });
      if (!existingAdmin) {
        const hashedPassword = await bcrypt.hash(process.env.ADMIN_PASSWORD || 'admin123', 10);
        await User.create({
          username: 'Admin',
          email: adminEmail,
          password: hashedPassword,
          role: 'admin'
        });
        console.log(`👑 Default Admin created: ${adminEmail}`);
      }
    })
    .catch(err => console.error('❌ MongoDB connection error:', err.message));
}

// Token tekshiruvchi middleware
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session' });
  }
}

// Spamdan himoya sozlamalari
const registerAttempts = new Map();
const MAX_TOTAL_USERS = 50000;

// 1. REGISTER
app.post('/api/register', async (req, res) => {
  try {
    const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    const history = (registerAttempts.get(ip) || []).filter(t => now - t < 15 * 60 * 1000);
    if (history.length >= 3) {
      return res.status(429).json({ error: 'Too many accounts created. Please try again in 15 minutes.' });
    }

    const totalUsers = await User.countDocuments();
    if (totalUsers >= MAX_TOTAL_USERS) {
      return res.status(503).json({ error: 'Registration is temporarily full.' });
    }

    const username = String(req.body.username || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (username.length < 2 || username.length > 30) {
      return res.status(400).json({ error: 'Username must be 2 to 30 characters.' });
    }
    if (email.length > 80 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6 || password.length > 64) {
      return res.status(400).json({ error: 'Password must be 6 to 64 characters.' });
    }

    const exists = await User.findOne({ email });
    if (exists) return res.status(400).json({ error: 'This email is already registered.' });

    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await User.create({ username, email, password: hashedPassword });

    history.push(now);
    registerAttempts.set(ip, history);

    const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, user: { username: user.username, email: user.email, role: user.role } });
  } catch (err) {
    console.error('Registration error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// 2. LOGIN
app.post('/api/login', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: 'Invalid email or password.' });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ error: 'Invalid email or password.' });

    user.lastActiveAt = new Date();
    await user.save();

    const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, user: { username: user.username, email: user.email, role: user.role } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// 3. LOGOUT
app.post('/api/logout', (_req, res) => {
  // Tokens are stateless; the client discards its token.
  res.json({ ok: true });
});

// 4. CURRENT USER — reading the current-user profile also refreshes presence.
app.get('/api/me', authMiddleware, async (req, res) => {
  try {
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { $set: { lastActiveAt: new Date() } },
      { new: true }
    ).select('-password');

    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ user });
  } catch (err) {
    console.error('Current-user lookup error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// 5. HEARTBEAT — lightweight authenticated presence update.
app.post('/api/ping', authMiddleware, async (req, res) => {
  try {
    const user = await User.findByIdAndUpdate(
      req.user.id,
      { $set: { lastActiveAt: new Date() } },
      { new: true }
    ).select('_id lastActiveAt');

    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json({ ok: true, lastActiveAt: user.lastActiveAt });
  } catch (err) {
    console.error('Heartbeat error:', err);
    res.status(500).json({ error: 'Server error' });
  }
});

// 6. ADMIN STATS & USER LIST. Keep /stats as a backwards-compatible alias.
async function sendAdminUsers(req, res) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Access denied' });

  try {
    const users = await User.find().select('-password').sort({ createdAt: -1 }).lean();
    const now = Date.now();
    const usersWithPresence = users.map(user => ({
      ...user,
      isOnline: user.lastActiveAt
        ? (now - new Date(user.lastActiveAt).getTime()) < ONLINE_WINDOW_MS
        : false
    }));

    // The panel lists regular accounts, so its counters exclude admin accounts too.
    const regularUsers = usersWithPresence.filter(user => user.role !== 'admin');
    const totalUsers = regularUsers.length;
    const totalOnline = regularUsers.filter(user => user.isOnline).length;

    res.json({ totalUsers, totalOnline, users: usersWithPresence });
  } catch (err) {
    console.error('Admin user-list error:', err);
    res.status(500).json({ error: 'Server error' });
  }
}

app.get('/api/admin/users', authMiddleware, sendAdminUsers);
app.get('/api/admin/stats', authMiddleware, sendAdminUsers);

// 7. ADMIN DELETE USER
app.delete('/api/admin/users/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
  if (String(req.params.id) === String(req.user.id)) {
    return res.status(400).json({ error: 'Cannot delete yourself' });
  }
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(400).json({ error: 'Invalid user id' });
  }

  try {
    // The supplied backend currently has only the User model/collection.
    // Separate saved-circuit collections require their actual model/schema to cascade safely.
    const deletedUser = await User.findByIdAndDelete(req.params.id);
    if (!deletedUser) return res.status(404).json({ error: 'User not found' });

    res.json({ deleted: true, id: String(deletedUser._id) });
  } catch (err) {
    console.error('Admin user deletion error:', err);
    res.status(500).json({ error: 'Could not delete user' });
  }
});

app.listen(PORT, () => {
  console.log(`🚀 CircuitLab server listening on port ${PORT}`);
});
