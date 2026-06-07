const rateLimit = require("express-rate-limit");
require("dotenv").config();
const express = require("express");
const mysql = require("mysql2");
const bcrypt = require("bcrypt");
const session = require("express-session");
const bodyParser = require("body-parser");
const path = require("path");
const helmet = require("helmet");
const csrf = require("csurf");
const https = require("https");
const fs = require("fs");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");

const app = express();
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));

// ─── Database ────────────────────────────────────────────────────────────────
const db = mysql.createConnection({
    host: process.env.DB_HOST || "localhost",
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASSWORD || "",
    database: process.env.DB_NAME || "secure_app"
});

db.connect(err => {
    if (err) throw err;
    console.log("MySQL Connected");
});

// ─── Middleware ───────────────────────────────────────────────────────────────
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static("public"));

app.use(session({
    secret: process.env.SESSION_SECRET || "change-this-development-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: true,
        sameSite: "strict",
        maxAge: 15 * 60 * 1000 // 15 minutes default
    }
}));

// Security headers
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            scriptSrc: ["'self'"],
            imgSrc: ["'self'", "data:"]
        }
    }
}));

// CSRF protection
const csrfProtection = csrf();
app.use(csrfProtection);

// Login rate limiter
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: "Too many login attempts. Try again later.",
    standardHeaders: true,
    legacyHeaders: false
});

// ─── Constants ────────────────────────────────────────────────────────────────
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_DURATION_MINUTES = 15;
const REMEMBER_ME_DURATION = 7 * 24 * 60 * 60 * 1000; // 7 days

// ─── Helpers ──────────────────────────────────────────────────────────────────
function isValidEmail(email) {
    const emailPattern = /^[^ ]+@[^ ]+\.[a-z]{2,3}$/;
    return emailPattern.test(email);
}

function isValidPassword(password) {
    return password.length >= 8 && password.length <= 50;
}

function isValidUsername(username) {
    return /^[a-zA-Z0-9_]{3,30}$/.test(username);
}

function getClientIP(req) {
    return (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
}

function renderError(res, message, backUrl = "/") {
    res.render("error", { message, backUrl });
}

function completeLogin(req, res, userId, rememberMe = false) {
    req.session.regenerate((err) => {
        if (err) return renderError(res, "Session error. Please try again.");

        req.session.user = userId;

        if (rememberMe) {
            req.session.cookie.maxAge = REMEMBER_ME_DURATION;
        }

        // Update last login info
        const ip = getClientIP(req);
        db.query(
            "UPDATE users SET last_login = NOW(), last_login_ip = ?, failed_attempts = 0 WHERE id = ?",
            [ip, userId]
        );

        res.redirect("/dashboard");
    });
}

// Auth middleware
function requireAuth(req, res, next) {
    if (!req.session.user) return res.redirect("/");
    next();
}

// ─── Routes ───────────────────────────────────────────────────────────────────

app.get("/", (req, res) => {
    if (req.session.user) return res.redirect("/dashboard");
    res.render("login", { csrfToken: req.csrfToken(), error: null });
});

app.get("/signup", (req, res) => {
    if (req.session.user) return res.redirect("/dashboard");
    res.render("signup", { csrfToken: req.csrfToken(), error: null });
});

// ─── Signup ───────────────────────────────────────────────────────────────────
app.post("/signup", async (req, res) => {
    let { username, email, password, confirmPassword } = req.body;

    username = (username || "").trim();
    email = (email || "").trim().toLowerCase();

    if (!username || !email || !password || !confirmPassword) {
        return res.render("signup", { csrfToken: req.csrfToken(), error: "All fields are required." });
    }

    if (!isValidUsername(username)) {
        return res.render("signup", { csrfToken: req.csrfToken(), error: "Username must be 3–30 characters (letters, numbers, underscores only)." });
    }

    if (!isValidEmail(email)) {
        return res.render("signup", { csrfToken: req.csrfToken(), error: "Invalid email format." });
    }

    if (!isValidPassword(password)) {
        return res.render("signup", { csrfToken: req.csrfToken(), error: "Password must be 8–50 characters." });
    }

    if (password !== confirmPassword) {
        return res.render("signup", { csrfToken: req.csrfToken(), error: "Passwords do not match." });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 12);
        db.query(
            "INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
            [username, email, hashedPassword],
            (err) => {
                if (err) {
                    return res.render("signup", { csrfToken: req.csrfToken(), error: "Email or username already in use." });
                }
                res.redirect("/?registered=1");
            }
        );
    } catch {
        renderError(res, "Server error. Please try again.");
    }
});

// ─── Login ────────────────────────────────────────────────────────────────────
app.post("/login", loginLimiter, (req, res) => {
    let { email, password, rememberMe } = req.body;

    email = (email || "").trim().toLowerCase();

    if (!email || !password) {
        return res.render("login", { csrfToken: req.csrfToken(), error: "All fields are required." });
    }

    if (!isValidEmail(email)) {
        return res.render("login", { csrfToken: req.csrfToken(), error: "Invalid email format." });
    }

    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, results) => {
        if (err || results.length === 0) {
            return res.render("login", { csrfToken: req.csrfToken(), error: "Invalid email or password." });
        }

        const user = results[0];

        // Check account lockout
        if (user.locked_until && new Date() < new Date(user.locked_until)) {
            const remaining = Math.ceil((new Date(user.locked_until) - new Date()) / 60000);
            return res.render("login", {
                csrfToken: req.csrfToken(),
                error: `Account locked. Try again in ${remaining} minute(s).`
            });
        }

        const match = await bcrypt.compare(password, user.password);

        if (!match) {
            const newAttempts = (user.failed_attempts || 0) + 1;
            let lockUpdate = "";
            let lockParams = [newAttempts, user.id];

            if (newAttempts >= MAX_FAILED_ATTEMPTS) {
                const lockUntil = new Date(Date.now() + LOCKOUT_DURATION_MINUTES * 60 * 1000);
                db.query(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    [newAttempts, lockUntil, user.id]
                );
                return res.render("login", {
                    csrfToken: req.csrfToken(),
                    error: `Too many failed attempts. Account locked for ${LOCKOUT_DURATION_MINUTES} minutes.`
                });
            }

            db.query("UPDATE users SET failed_attempts = ? WHERE id = ?", [newAttempts, user.id]);
            const attemptsLeft = MAX_FAILED_ATTEMPTS - newAttempts;
            return res.render("login", {
                csrfToken: req.csrfToken(),
                error: `Invalid email or password. ${attemptsLeft} attempt(s) remaining before lockout.`
            });
        }

        // Reset lockout on successful password match
        db.query("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", [user.id]);

        const remember = rememberMe === "on";

        if (!user.two_factor_enabled) {
            req.session.pending2FASetupUser = user.id;
            req.session.rememberMe = remember;
            return res.redirect("/setup-2fa");
        }

        req.session.pending2FAUser = user.id;
        req.session.rememberMe = remember;
        res.redirect("/verify-2fa");
    });
});

// ─── Setup 2FA ────────────────────────────────────────────────────────────────
app.get("/setup-2fa", (req, res) => {
    const userId = req.session.pending2FASetupUser || req.session.user;
    if (!userId) return res.redirect("/");

    db.query("SELECT id, email, two_factor_enabled FROM users WHERE id = ?", [userId], async (err, results) => {
        if (err || results.length === 0) return renderError(res, "User not found.");

        const user = results[0];
        if (user.two_factor_enabled) return res.redirect("/dashboard");

        const secret = speakeasy.generateSecret({ name: `SecureApp (${user.email})` });
        req.session.pending2FASecret = secret.base32;

        try {
            const qrCode = await QRCode.toDataURL(secret.otpauth_url);
            res.render("setup-2fa", { qrCode, manualKey: secret.base32, csrfToken: req.csrfToken(), error: null });
        } catch {
            renderError(res, "Could not generate 2FA QR code.");
        }
    });
});

app.post("/setup-2fa", (req, res) => {
    const userId = req.session.pending2FASetupUser || req.session.user;
    const secret = req.session.pending2FASecret;
    const token = (req.body.token || "").replace(/\s/g, "");

    if (!userId || !secret) return res.redirect("/");

    const verified = speakeasy.totp.verify({ secret, encoding: "base32", token, window: 1 });

    if (!verified) {
        // Re-render with error — need to regenerate QR
        db.query("SELECT email FROM users WHERE id = ?", [userId], async (err, results) => {
            if (err || results.length === 0) return renderError(res, "User not found.");
            try {
                const qrCode = await QRCode.toDataURL(
                    speakeasy.otpauthURL({ secret, label: `SecureApp (${results[0].email})`, encoding: "base32" })
                );
                res.render("setup-2fa", { qrCode, manualKey: secret, csrfToken: req.csrfToken(), error: "Invalid code. Try again." });
            } catch {
                renderError(res, "Could not generate 2FA QR code.");
            }
        });
        return;
    }

    db.query("UPDATE users SET two_factor_secret = ?, two_factor_enabled = 1 WHERE id = ?", [secret, userId], (err) => {
        if (err) return renderError(res, "Could not enable 2FA.");
        delete req.session.pending2FASetupUser;
        delete req.session.pending2FASecret;
        completeLogin(req, res, userId, req.session.rememberMe);
    });
});

// ─── Verify 2FA ───────────────────────────────────────────────────────────────
app.get("/verify-2fa", (req, res) => {
    if (!req.session.pending2FAUser) return res.redirect("/");
    res.render("verify-2fa", { csrfToken: req.csrfToken(), error: null });
});

app.post("/verify-2fa", (req, res) => {
    const userId = req.session.pending2FAUser;
    const token = (req.body.token || "").replace(/\s/g, "");

    if (!userId) return res.redirect("/");

    db.query("SELECT two_factor_secret FROM users WHERE id = ?", [userId], (err, results) => {
        if (err || results.length === 0) return renderError(res, "User not found.");

        const verified = speakeasy.totp.verify({
            secret: results[0].two_factor_secret,
            encoding: "base32",
            token,
            window: 1
        });

        if (!verified) {
            return res.render("verify-2fa", { csrfToken: req.csrfToken(), error: "Invalid code. Please try again." });
        }

        delete req.session.pending2FAUser;
        completeLogin(req, res, userId, req.session.rememberMe);
    });
});

// ─── Disable 2FA ─────────────────────────────────────────────────────────────
app.post("/disable-2fa", requireAuth, (req, res) => {
    const userId = req.session.user;
    const token = (req.body.token || "").replace(/\s/g, "");

    db.query("SELECT two_factor_secret FROM users WHERE id = ?", [userId], (err, results) => {
        if (err || results.length === 0) return renderError(res, "User not found.");

        const verified = speakeasy.totp.verify({
            secret: results[0].two_factor_secret,
            encoding: "base32",
            token,
            window: 1
        });

        if (!verified) return res.redirect("/dashboard?error=invalid2fa");

        db.query("UPDATE users SET two_factor_secret = NULL, two_factor_enabled = 0 WHERE id = ?", [userId], (err) => {
            if (err) return renderError(res, "Could not disable 2FA.");
            res.redirect("/dashboard?msg=2fa_disabled");
        });
    });
});

// ─── Dashboard ────────────────────────────────────────────────────────────────
app.get("/dashboard", requireAuth, (req, res) => {
    db.query(
        "SELECT id, username, email, two_factor_enabled, last_login, last_login_ip, created_at FROM users WHERE id = ?",
        [req.session.user],
        (err, results) => {
            if (err || results.length === 0) return renderError(res, "Could not load user data.");
            const user = results[0];
            const msg = req.query.msg || null;
            const error = req.query.error || null;
            res.render("dashboard", { user, csrfToken: req.csrfToken(), msg, error });
        }
    );
});

// ─── Logout ───────────────────────────────────────────────────────────────────
app.get("/logout", (req, res) => {
    req.session.destroy(() => res.redirect("/"));
});

// ─── 404 ──────────────────────────────────────────────────────────────────────
app.use((req, res) => {
    res.status(404).render("error", { message: "Page not found.", backUrl: "/" });
});

// ─── Server ───────────────────────────────────────────────────────────────────
const sslOptions = {
    key: fs.readFileSync("./ssl/server.key"),
    cert: fs.readFileSync("./ssl/server.cert")
};

https.createServer(sslOptions, app).listen(3000, () => {
    console.log("Server running on https://localhost:3000");
});
