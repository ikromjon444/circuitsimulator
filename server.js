import express from 'express';
import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cors from 'cors';
import dotenv from 'dotenv';
import User from './models/User.js';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 4173;
const JWT_SECRET = process.env.JWT_SECRET || 'circuitlab_secret_key_2026';

// Barcha frontend domenlaridan keladigan so'rovlarga ruxsat (CORS)
app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '10kb' }));

// MongoDB ulanishi va avtomatik Admin yaratish
const mongoUri = process.env.MONGODB_URI || process.env.MONGO_URI;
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

// Server ishlayotganini tekshirish uchun asosiy sahifa
app.get('/', (req, res) => {
  res.json({ status: 'OK', message: 'CircuitLab Backend API is running!' });
});

// Token tekshiruvchi middleware (Authorization: Bearer <token>)
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired session' });
  }
}

// Spamdan himoya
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
  } catch {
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

    const token = jwt.sign({ id: user._id, role: user.role, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ ok: true, token, user: { username: user.username, email: user.email, role: user.role } });
  } catch {
    res.status(500).json({ error: 'Server error' });
  }
});

// 3. CURRENT USER
app.get('/api/me', authMiddleware, async (req, res) => {
  const user = await User.findById(req.user.id).select('-password');
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ user });
});

// 4. ADMIN STATS & USER LIST
app.get('/api/admin/stats', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
  const users = await User.find().select('-password').sort({ createdAt: -1 });
  res.json({ users });
});

// 5. ADMIN DELETE USER
app.delete('/api/admin/users/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Access denied' });
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
  await User.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`🚀 Backend API running on port ${PORT}`);
});
