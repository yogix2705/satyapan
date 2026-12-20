const express = require("express");
const crypto = require("crypto");
const QRCode = require("qrcode");

const app = express();
app.use(express.json());
app.use(express.static("public"));
app.get("/", function (req, res) {
  res.redirect("/verifier.html");
});

// Mock UIDAI issuer: a test key pair. In production, UIDAI's public key is used.
const issuer = crypto.generateKeyPairSync("ed25519");
const PERSON = { name: "Murugan K", photo: "match", live: "confirmed" };

// Rules engine: fixed allow-list. The AI can suggest, but never go beyond this.
const ALLOWED = ["name", "photo", "live"];
const PURPOSES = {
  room:   { label: "Renting a room",   fields: ["name", "photo", "live"], hours: 24 },
  job:    { label: "Hiring a worker",  fields: ["name", "photo", "live"], hours: 24 },
  clinic: { label: "Clinic check-in",  fields: ["name", "photo"],         hours: 24 }
};

const requests = {};
const scans = {};

function signCredential(requestId, fields, expiresAt) {
  const claims = {};
  fields.forEach(function (f) { claims[f] = PERSON[f]; });
  const data = Buffer.from(JSON.stringify({ requestId: requestId, expiresAt: expiresAt, claims: claims }));
  const sig = crypto.sign(null, data, issuer.privateKey);
  return { data: data.toString("base64"), sig: sig.toString("base64") };
}

function verifyCredential(c) {
  const data = Buffer.from(c.data, "base64");
  const ok = crypto.verify(null, data, issuer.publicKey, Buffer.from(c.sig, "base64"));
  if (!ok) return { ok: false, reason: "Bad signature" };
  const payload = JSON.parse(data.toString());
  if (Date.now() > payload.expiresAt) return { ok: false, reason: "Expired" };
  return { ok: true, payload: payload };
}

app.post("/api/requests", async function (req, res) {
  const purpose = req.body.purpose;
  const overAsk = req.body.overAsk;
  const rule = PURPOSES[purpose];
  if (!rule) return res.status(400).json({ error: "Unknown purpose" });

  const verifierId = "demo-verifier";
  const now = Date.now();
  scans[verifierId] = (scans[verifierId] || []).filter(function (t) { return now - t < 600000; });
  if (scans[verifierId].length >= 5) {
    return res.status(429).json({ error: "Too many requests. Paused for review." });
  }
  scans[verifierId].push(now);

  const asked = overAsk ? rule.fields.concat(["address", "dob"]) : rule.fields;
  const fields = asked.filter(function (f) { return ALLOWED.includes(f) && rule.fields.includes(f); });
  const blocked = asked.filter(function (f) { return !fields.includes(f); });

  const id = "REQ-" + crypto.randomBytes(3).toString("hex").toUpperCase();
  requests[id] = {
    id: id,
    purpose: rule.label,
    fields: fields,
    blocked: blocked,
    expiresAt: now + rule.hours * 3600000,
    status: "waiting",
    card: null,
    helper: null,
    deletionProof: null
  };

 const proto = req.headers["x-forwarded-proto"] || "http";
const url = proto + "://" + req.headers.host + "/citizen.html?id=" + id;
  const qr = await QRCode.toDataURL(url, { width: 260 });
  res.json({ id: id, qr: qr });
});

app.get("/api/requests/:id", function (req, res) {
  const r = requests[req.params.id];
  if (!r) return res.status(404).json({ error: "Not found" });
  if (r.status === "waiting") r.status = "opened";
  res.json({ id: r.id, purpose: r.purpose, fields: r.fields, blocked: r.blocked,
             expiresAt: r.expiresAt, status: r.status });
});

app.post("/api/requests/:id/consent", function (req, res) {
  const r = requests[req.params.id];
  if (!r) return res.status(404).json({ error: "Not found" });
  const allow = req.body.allow;
  const helper = req.body.helper;
  if (helper) r.helper = helper;
  if (!allow) {
    r.status = "denied";
    return res.json({ status: r.status });
  }

  const cred = signCredential(r.id, r.fields, r.expiresAt);
  const check = verifyCredential(cred);
  if (!check.ok) {
    r.status = "failed";
    return res.json({ status: r.status, reason: check.reason });
  }

  r.status = "verified";
  r.card = Object.assign({}, check.payload.claims, {
    validTill: new Date(r.expiresAt).toLocaleString("en-IN")
  });
  res.json({ status: r.status });
});

app.get("/api/requests/:id/status", function (req, res) {
  const r = requests[req.params.id];
  if (!r) return res.status(404).json({ error: "Not found" });
  res.json({ status: r.status, card: r.card, deletionProof: r.deletionProof, helper: r.helper });
});

app.post("/api/requests/:id/revoke", function (req, res) {
  const r = requests[req.params.id];
  if (!r) return res.status(404).json({ error: "Not found" });
  r.card = null;
  r.status = "revoked";
  const deletedAt = new Date().toISOString();
  r.deletionProof = crypto.createHash("sha256").update(r.id + deletedAt).digest("hex").slice(0, 16);
  res.json({ status: r.status, deletionProof: r.deletionProof, deletedAt: deletedAt });
});

var PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", function () {
  console.log("Running on port " + PORT);
});
