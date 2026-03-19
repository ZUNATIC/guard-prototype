require("dotenv").config();
const express = require("express");
const bodyParser = require("body-parser");
const nodemailer = require("nodemailer");
const path = require("path");
const sqlite3 = require("sqlite3").verbose();
const cors = require("cors"); // We may need CORS if contentScript fetches from a different origin like chatgpt.com

const app = express();
app.use(cors());
app.use(bodyParser.json());

// Reusable SMTP transporter
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT) || 587,
  secure: process.env.SMTP_SECURE === "true", // true for 465, false for 587
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// Initialize SQLite database
const DB_PATH = path.join(__dirname, "database.sqlite");
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) console.error("Error opening database:", err);
  else {
    // Schema Migration: Check if 'hash' exists, if not recreate table
    db.get("PRAGMA table_info(files)", (err, info) => {
      if (!err && info) {
        db.all("PRAGMA table_info(files)", (err, cols) => {
          const hasHash = cols.some(c => c.name === 'hash');
          if (!hasHash) {
            console.log("ExfilGuard Backend: Legacy database detected. Recreating table for hash-based classification...");
            db.serialize(() => {
              db.run("DROP TABLE IF EXISTS files");
              createFilesTable();
            });
          } else {
            createFilesTable();
          }
        });
      } else {
        createFilesTable();
      }
    });
  }
});

function createFilesTable() {
  db.run(`CREATE TABLE IF NOT EXISTS files (
    hash TEXT PRIMARY KEY,
    name TEXT,
    classification TEXT DEFAULT 'Untagged',
    lastSeenAt TEXT,
    seenCount INTEGER DEFAULT 1
  )`);
}

function insertOrUpdateFile(hash, name) {
  return new Promise((resolve, reject) => {
    if (!hash || typeof hash !== "string") return resolve();
    const now = new Date().toISOString();

    db.get("SELECT hash, seenCount, name FROM files WHERE hash = ?", [hash], (err, row) => {
      if (err) return reject(err);

      if (row) {
        // Update seen count and ensure we keep the latest filename for reference
        db.run("UPDATE files SET lastSeenAt = ?, seenCount = ?, name = ? WHERE hash = ?",
          [now, row.seenCount + 1, name || row.name, hash], err => err ? reject(err) : resolve());
      } else {
        db.run("INSERT INTO files (hash, name, classification, lastSeenAt, seenCount) VALUES (?, ?, ?, ?, ?)",
          [hash, name, 'Untagged', now, 1], err => err ? reject(err) : resolve());
      }
    });
  });
}

// Admin Authentication Middleware
const requireAdminAuth = (req, res, next) => {
  const adminPassword = process.env.ADMIN_PASSWORD || "admin123";
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ") || authHeader.split(" ")[1] !== adminPassword) {
    return res.status(401).json({ error: "Unauthorized" });
  }
  next();
};

// API the extension calls when an upload is blocked
app.post("/api/alert", async (req, res) => {
  const {
    eventType,
    timestamp,
    url,
    hostname,
    reason,
    fileNames,
    adminEmail
  } = req.body;

  const subject = `[Insider Threat] Upload blocked on ${hostname}`;
  const fileList = (Array.isArray(fileNames) ? fileNames : []).join(", ") || "(no filenames available)";

  const textBody = `
Event: ${eventType}
Time: ${timestamp}
Hostname: ${hostname}
URL: ${url}
Reason: ${reason}
Files: ${fileList}
`;

  try {
    // Persist file metadata in SQLite DB using hashes
    const validFiles = Array.isArray(req.body.files) ? req.body.files : []; // Expecting objects { name, hash }
    for (const file of validFiles) {
      if (file.hash) {
        await insertOrUpdateFile(file.hash, file.name);
      }
    }

    // Send email asynchronously without blocking the response
    if (adminEmail) {
      transporter.sendMail({
        from: process.env.FROM_EMAIL,
        to: adminEmail,
        subject,
        text: textBody
      }).catch(err => console.error("SMTP Error:", err));
    }

    res.json({ ok: true });
  } catch (err) {
    console.error("Error processing alert:", err);
    res.status(500).json({ ok: false, error: "Failed to process alert" });
  }
});

// Extension API: Retrieve classification for a file before uploading by its HASH
// No auth required here so the content script can check seamlessly
app.get("/api/classification/:hash", (req, res) => {
  const hash = req.params.hash;
  db.get("SELECT classification FROM files WHERE hash = ?", [hash], (err, row) => {
    if (err) return res.status(500).json({ error: "Database error" });

    if (row && row.classification) {
      res.json({ ok: true, classification: row.classification });
    } else {
      res.json({ ok: true, classification: "Untagged" });
    }
  });
});

// Extension API: Retrieve ALL classifications in one synchronous batch for local caching
app.get("/api/classifications", (req, res) => {
  db.all("SELECT hash, classification FROM files", [], (err, rows) => {
    if (err) return res.status(500).json({ error: "Database error" });

    const classifications = {};
    rows.forEach(row => classifications[row.hash] = row.classification);
    res.json({ ok: true, classifications });
  });
});

// Admin API: list files and update tags
app.get("/api/admin/files", requireAdminAuth, (req, res) => {
  db.all("SELECT * FROM files ORDER BY lastSeenAt DESC", [], (err, rows) => {
    if (err) return res.status(500).json({ error: "Database error" });
    res.json({ files: rows });
  });
});

app.post("/api/admin/files/:hash/tag", requireAdminAuth, (req, res) => {
  const hash = req.params.hash;
  const { classification, name } = req.body || {};

  if (!['Public', 'Internal', 'Confidential', 'Secret', 'Top Secret'].includes(classification)) {
    return res.status(400).json({ error: "Invalid classification" });
  }

  db.run("UPDATE files SET classification = ? WHERE hash = ?", [classification, hash], function (err) {
    if (err) return res.status(500).json({ error: "Database error" });

    if (this.changes === 0) {
      // Create if it didn't exist
      const now = new Date().toISOString();
      db.run("INSERT INTO files (hash, name, classification, lastSeenAt, seenCount) VALUES (?, ?, ?, ?, ?)",
        [hash, name || 'Unknown', classification, now, 0], (err) => {
          if (err) return res.status(500).json({ error: "Database error" });
          res.json({ ok: true, hash, classification });
        });
    } else {
      res.json({ ok: true, hash, classification });
    }
  });
});

// Admin Auth Endpoint
app.post("/api/admin/login", (req, res) => {
  const { password } = req.body;
  const adminPassword = process.env.ADMIN_PASSWORD || "admin123";
  if (password === adminPassword) {
    res.json({ ok: true, token: password });
  } else {
    res.status(401).json({ ok: false, error: "Invalid password" });
  }
});

// Serve static admin UI
app.use(express.static(__dirname));

const port = process.env.PORT || 4000;
app.listen(port, () => {
  console.log(`Alert backend listening on port ${port}`);
});