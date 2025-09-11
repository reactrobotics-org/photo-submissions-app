const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bodyParser = require('body-parser');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

// Create uploads directory
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, { recursive: true });
}

// Database setup
const db = new sqlite3.Database('app.db');

// Create tables
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT UNIQUE,
        password TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS submissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        photo_path TEXT,
        description TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users (id)
    )`);
});

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));

// Session setup
app.use(session({
    secret: process.env.SESSION_SECRET || 'simple-secret-key-12345',
    resave: false,
    saveUninitialized: false,
    cookie: { 
        maxAge: 24 * 60 * 60 * 1000 // 24 hours
    }
}));

// File upload setup
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, file.fieldname + '-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 }
});

// Auth middleware
function requireAuth(req, res, next) {
    if (req.session.userId) {
        next();
    } else {
        res.redirect('/login');
    }
}

// Routes
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/signup', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'signup.html'));
});

app.get('/submit', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'submit.html'));
});

app.get('/my-submissions', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'submissions.html'));
});

app.get('/scoreboard', requireAuth, (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'scoreboard.html'));
});

// API Routes
app.post('/api/signup', async (req, res) => {
    const { username, email, password } = req.body;
    
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        db.run('INSERT INTO users (username, email, password) VALUES (?, ?, ?)', 
               [username, email, hashedPassword], 
               function(err) {
                   if (err) {
                       return res.status(400).json({ error: 'Username or email already exists' });
                   }
                   req.session.userId = this.lastID;
                   res.json({ success: true });
               });
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    
    db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
        if (err || !user) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }
        
        const isValidPassword = await bcrypt.compare(password, user.password);
        
        if (!isValidPassword) {
            return res.status(400).json({ error: 'Invalid credentials' });
        }
        
        req.session.userId = user.id;
        res.json({ success: true });
    });
});

app.post('/api/logout', (req, res) => {
    req.session.destroy((err) => {
        res.json({ success: true });
    });
});

app.post('/api/submit', requireAuth, upload.single('photo'), (req, res) => {
    const { description } = req.body;
    const photoPath = req.file ? req.file.filename : null;
    
    if (!photoPath || !description) {
        return res.status(400).json({ error: 'Photo and description are required' });
    }

    db.run('INSERT INTO submissions (user_id, photo_path, description) VALUES (?, ?, ?)', 
           [req.session.userId, photoPath, description], 
           function(err) {
               if (err) {
                   return res.status(500).json({ error: 'Failed to save submission' });
               }
               res.json({ success: true });
           });
});

app.get('/api/my-submissions', requireAuth, (req, res) => {
    db.all('SELECT * FROM submissions WHERE user_id = ? ORDER BY created_at DESC', 
           [req.session.userId], 
           (err, rows) => {
               if (err) {
                   return res.status(500).json({ error: 'Failed to fetch submissions' });
               }
               res.json(rows);
           });
});

app.get('/api/scoreboard', requireAuth, (req, res) => {
    db.all(`
        SELECT u.username, u.email, 
               COALESCE(COUNT(s.id), 0) as submission_count,
               MAX(s.created_at) as last_submission
        FROM users u
        LEFT JOIN submissions s ON u.id = s.user_id
        GROUP BY u.id, u.username, u.email
        ORDER BY submission_count DESC, u.username ASC
    `, (err, rows) => {
        if (err) {
            return res.status(500).json({ error: 'Failed to fetch scoreboard' });
        }
        res.json(rows);
    });
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});