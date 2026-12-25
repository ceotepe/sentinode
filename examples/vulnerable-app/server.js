// A deliberately INSECURE example app, used to demonstrate sentinode.
// Do NOT copy these patterns. Every line here is a finding on purpose.
import express from "express";
import { execSync } from "node:child_process";
import Database from "better-sqlite3"; // illustrative; not required to read the file

const app = express();
app.use(express.json()); // no size limit -> unbounded-body

const db = new Database(":memory:");

// Hard-coded secret -> hardcoded-secret
const API_KEY = "sk_live_1234567890abcdefABCDEF";

// SQL injection: query built by concatenation -> sql-injection
app.get("/api/users", (req, res) => {
  const name = req.query.name;
  const rows = db.prepare("SELECT * FROM users WHERE name = '" + name + "'").all();
  res.json(rows);
});

// Command injection: shell command with interpolation -> command-injection
app.get("/api/ping", (req, res) => {
  const host = req.query.host;
  const out = execSync(`ping -c 1 ${host}`).toString();
  res.send(out);
});

// Open CORS with credentials -> open-cors
app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "*");
  next();
});

// No helmet (missing-security-headers), no rate limit (missing-rate-limit)
app.listen(3000, () => console.log("vulnerable app on :3000"));
