// INTENTIONALLY VULNERABLE demo file used by CodeGuard tests. Do NOT use this code.
const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const crypto = require("crypto");
const cors = require("cors");
const app = express();

app.use(cors({ origin: "*" }));

app.get("/user", (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`, (err, rows) => res.json(rows));
});

app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.send(out));
});

app.get("/download", (req, res) => {
  res.sendFile(__dirname + "/files/" + req.query.name);
});

app.post("/calc", (req, res) => {
  res.send(String(eval(req.body.expr)));
});

function showMessage(msg) {
  document.getElementById("output").innerHTML = msg;
  document.getElementById("title").innerHTML = "";
}

const sessionToken = Math.random().toString(36).slice(2);
const hash = crypto.createHash("md5").update("data").digest("hex");
const agent = new https.Agent({ rejectUnauthorized: false });
const apiKey = "a8f5f167f44f4964e6c998dee827110c";

// Safe examples (should NOT be flagged)
db.query("SELECT * FROM users WHERE id = ?", [req.query.id]);
element.textContent = msg;
const key = process.env.API_KEY;

// More vulnerable patterns
const allocations = db.collection("allocations").find({ $where: `this.userId == ${userId}` });
swig.setDefaults({ autoescape: false });
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: false } }));
