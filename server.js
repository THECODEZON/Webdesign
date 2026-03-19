const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
app.use(express.json({ limit: '20mb' }));
app.use(express.urlencoded({ limit: '20mb', extended: true }));
app.use(cors()); // Allow frontend index.html to fetch

const PORT = 3001;
const JWT_SECRET = 'super_secret_stich_jwt_key_2026';

// Initialize SQLite Database
const db = new sqlite3.Database('./database.sqlite', (err) => {
    if (err) console.error("Database Error:", err);
    else console.log("Connected to SQLite Database");
});

// Database Schema
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT,
        image TEXT DEFAULT '',
        bio TEXT DEFAULT '',
        joinedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
        isPublic INTEGER DEFAULT 0,
        emailAlerts INTEGER DEFAULT 1,
        loginAlerts INTEGER DEFAULT 1
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS reset_tokens (
        email TEXT,
        token TEXT,
        expiresAt DATETIME
    )`);
});

// Auth Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: "Access Denied" });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid Token" });
        req.user = user;
        next();
    });
};

/* =========================================================
   AUTHENTICATION ENDPOINTS
========================================================= */

// Registration (Signup)
app.post('/api/signup', async (req, res) => {
    const { name, email, password } = req.body;
    if (!name || !email || !password) return res.status(400).json({ error: "Missing fields" });
    if (password.length < 6) return res.status(400).json({ error: "Password must be >= 6 chars" });

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const stmt = db.prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)");
        
        stmt.run([name, email, hashedPassword], function(err) {
            if (err) {
                if (err.message.includes("UNIQUE")) return res.status(409).json({ error: "Email already exists" });
                return res.status(500).json({ error: "DB Error" });
            }
            res.status(201).json({ message: "User created successfully" });
        });
        stmt.finalize();
    } catch (e) {
        res.status(500).json({ error: "Server Error" });
    }
});

// Login
app.post('/api/login', (req, res) => {
    const { email, password, rememberMe } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Missing fields" });

    db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
        if (err || !user) return res.status(401).json({ error: "Invalid email or password" });

        const validPass = await bcrypt.compare(password, user.password);
        if (!validPass) return res.status(401).json({ error: "Invalid email or password" });

        const expiresIn = rememberMe ? '30d' : '1d';
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn });

        res.json({ message: "Login successful", token, user: { name: user.name, image: user.image } });
    });
});

// Forgot Password
app.post('/api/forgot-password', (req, res) => {
    const { email } = req.body;
    const token = Math.random().toString(36).substr(2, 10) + Math.random().toString(36).substr(2, 10);
    const expires = new Date(Date.now() + 3600000).toISOString(); // 1 hr
    
    db.run("DELETE FROM reset_tokens WHERE email = ?", [email]);
    db.run("INSERT INTO reset_tokens (email, token, expiresAt) VALUES (?, ?, ?)", [email, token, expires], (err) => {
        if (err) return res.status(500).json({ error: "DB Error" });
        console.log(`\n===================================\n[FORGOT PASSWORD SIMULATION]\nEmail: ${email}\nReset Token: ${token}\n(Use this token on the UI to reset password)\n===================================\n`);
        res.json({ message: "If account exists, token logged to terminal." });
    });
});

// Reset Password
app.post('/api/reset-password', async (req, res) => {
    const { token, newPassword } = req.body;
    if (newPassword.length < 6) return res.status(400).json({ error: "Password must be >= 6 chars" });

    db.get('SELECT * FROM reset_tokens WHERE token = ? AND expiresAt > CURRENT_TIMESTAMP', [token], async (err, resetData) => {
        if (err || !resetData) return res.status(400).json({ error: "Invalid or expired token" });

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        db.run('UPDATE users SET password = ? WHERE email = ?', [hashedPassword, resetData.email], (err) => {
            if (err) return res.status(500).json({ error: "DB Error" });
            db.run('DELETE FROM reset_tokens WHERE token = ?', [token]);
            res.json({ message: "Password updated successfully" });
        });
    });
});

/* =========================================================
   PROFILE & SETTINGS ENDPOINTS (Protected)
========================================================= */

// Get Profile
app.get('/api/profile', authenticateToken, (req, res) => {
    db.get('SELECT id, name, email, image, bio, joinedAt, isPublic, emailAlerts, loginAlerts FROM users WHERE id = ?', [req.user.id], (err, user) => {
        if (err || !user) return res.status(404).json({ error: "User not found" });
        res.json(user);
    });
});

// Update Profile
app.put('/api/profile', authenticateToken, (req, res) => {
    const { name, bio, image } = req.body;
    db.run('UPDATE users SET name = ?, bio = ?, image = ? WHERE id = ?', [name, bio, image, req.user.id], function(err) {
        if (err) return res.status(500).json({ error: "Failed to update profile" });
        res.json({ message: "Profile updated successfully" });
    });
});

// Update Settings / Password
app.put('/api/settings', authenticateToken, (req, res) => {
    const { action, isPublic, emailAlerts, loginAlerts, oldPassword, newPassword } = req.body;
    
    if (action === "PREFS") {
        db.run('UPDATE users SET isPublic = ?, emailAlerts = ?, loginAlerts = ? WHERE id = ?', [isPublic?1:0, emailAlerts?1:0, loginAlerts?1:0, req.user.id], (err) => {
            if (err) return res.status(500).json({ error: "Failed to save settings" });
            res.json({ message: "Preferences saved" });
        });
    } else if (action === "PASSWORD") {
        if (newPassword.length < 6) return res.status(400).json({ error: "Password must be >= 6 chars" });
        
        db.get('SELECT password FROM users WHERE id = ?', [req.user.id], async (err, user) => {
            if (err || !user) return res.status(404).json({ error: "User not found" });
            
            const valid = await bcrypt.compare(oldPassword, user.password);
            if (!valid) return res.status(400).json({ error: "Incorrect old password" });

            const hashed = await bcrypt.hash(newPassword, 10);
            db.run('UPDATE users SET password = ? WHERE id = ?', [hashed, req.user.id], (err) => {
                if (err) return res.status(500).json({ error: "DB Error" });
                res.json({ message: "Password securely updated" });
            });
        });
    }
});

app.listen(PORT, () => console.log(`🚀 Authentication Backend API Running on http://localhost:${PORT}`));
