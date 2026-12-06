
require("dotenv").config();

const express = require("express");
const { MongoClient, ObjectId } = require("mongodb");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.disable("x-powered-by");

const {
  MONGODB_URI,
  ADMIN_EMAIL,
  HEROKU_API_KEY
} = process.env;

if (!MONGODB_URI || !ADMIN_EMAIL || !HEROKU_API_KEY) {
  console.error("Missing required environment variables");
  process.exit(1);
}

const PORT = process.env.PORT || 3000;
const ADMIN = ADMIN_EMAIL.trim().toLowerCase();

const TOKEN_SECRET = crypto
  .createHash("sha256")
  .update(MONGODB_URI + ADMIN)
  .digest();

const HEROKU = "https://api.heroku.com";

const BUILD_PACKS = {
  node: "https://github.com/heroku/heroku-buildpack-nodejs",
  python: "https://github.com/heroku/heroku-buildpack-python",
  php: "https://github.com/heroku/heroku-buildpack-php"
};

let users;
let hostedApps;

function signToken(payload) {
  const body = Buffer
    .from(JSON.stringify(payload))
    .toString("base64url");

  const signature = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(body)
    .digest("base64url");

  return body + "." + signature;
}

function verifyToken(token) {
  if (!token) return null;

  const parts = token.split(".");

  if (parts.length !== 2) return null;

  const expected = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(parts[0])
    .digest();

  let actual;

  try {
    actual = Buffer.from(parts[1], "base64url");
  } catch {
    return null;
  }

  if (
    actual.length !== expected.length ||
    !crypto.timingSafeEqual(actual, expected)
  ) return null;

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    if (payload.exp < Date.now()) return null;

    return payload;
  } catch {
    return null;
  }
}

function setCookie(res, user) {
  const token = signToken({
    id: user._id.toString(),
    email: user.email,
    exp: Date.now() + 7 * 86400000
  });

  res.cookie("miyora_session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 7 * 86400000,
    path: "/"
  });
}

function auth(req, res, next) {
  const token = req.cookies?.miyora_session ||
    req.headers.authorization?.replace(/^Bearer\s+/i, "");

  const payload = verifyToken(token);

  if (!payload) {
    return res.status(401).json({
      error: "Please sign in again."
    });
  }

  req.user = payload;
  next();
}

function adminOnly(req, res, next) {
  if (req.user.email !== ADMIN) {
    return res.status(403).json({
      error: "Admin access required."
    });
  }

  next();
}

function cleanName(name) {
  return String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 25);
}

async function herokuRequest(endpoint, method = "GET", body) {
  const response = await fetch(HEROKU + endpoint, {
    method,
    headers: {
      Authorization: `Bearer ${HEROKU_API_KEY}`,
      Accept: "application/vnd.heroku+json; version=3",
      "Content-Type": "application/json"
    },
    body: body ? JSON.stringify(body) : undefined
  });

  const raw = await response.text();

  let data = {};

  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    data = { message: raw };
  }

  if (!response.ok) {
    throw new Error(
      data.message || `Heroku API error: ${response.status}`
    );
  }

  return data;
}

/* WEBSITE */

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/health", (req, res) => {
  res.json({
    status: "online",
    name: "MIYORA CLOUD"
  });
});

/* REGISTER */

app.post("/api/auth/register", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (
      !name ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      password.length < 8
    ) {
      return res.status(400).json({
        error: "Enter a valid name, email and password."
      });
    }

    if (await users.findOne({ email })) {
      return res.status(409).json({
        error: "Email already registered."
      });
    }

    const user = {
      name,
      email,
      passwordHash: await bcrypt.hash(password, 12),
      role: email === ADMIN ? "admin" : "user",
      createdAt: new Date()
    };

    const result = await users.insertOne(user);
    user._id = result.insertedId;

    setCookie(res, user);

    res.json({
      user: {
        name: user.name,
        email: user.email,
        role: user.role
      }
    });

  } catch (error) {
    res.status(500).json({
      error: "Registration failed."
    });
  }
});

/* LOGIN */

app.post("/api/auth/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const user = await users.findOne({ email });

    if (
      !user ||
      !(await bcrypt.compare(password, user.passwordHash))
    ) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    setCookie(res, user);

    res.json({
      user: {
        name: user.name,
        email: user.email,
        role: user.role
      }
    });

  } catch {
    res.status(500).json({
      error: "Login failed."
    });
  }
});

/* LOGOUT */

app.post("/api/auth/logout", (req, res) => {
  res.clearCookie("miyora_session", {
    httpOnly: true,
    sameSite: "lax",
    path: "/"
  });

  res.json({ success: true });
});

/* CURRENT USER */

app.get("/api/me", auth, async (req, res) => {
  const user = await users.findOne({
    _id: new ObjectId(req.user.id)
  });

  if (!user) {
    return res.status(401).json({
      error: "Account not found."
    });
  }

  res.json({
    user: {
      name: user.name,
      email: user.email,
      role: user.role
    }
  });
});

/* DASHBOARD */

app.get("/api/dashboard", auth, async (req, res) => {
  const filter = req.user.email === ADMIN
    ? {}
    : { ownerId: req.user.id };

  const apps = await hostedApps
    .find(filter)
    .sort({ createdAt: -1 })
    .toArray();

  res.json({
    apps: apps.map(a => ({
      id: a._id,
      name: a.name,
      herokuName: a.herokuName,
      language: a.language,
      status: a.status,
      url: a.url,
      createdAt: a.createdAt
    }))
  });
});

/* CREATE HEROKU APP */

app.post("/api/apps", auth, async (req, res) => {
  try {
    const language = String(req.body.language || "node").toLowerCase();

    if (!BUILD_PACKS[language]) {
      return res.status(400).json({
        error: "Invalid runtime."
      });
    }

    const count = await hostedApps.countDocuments({
      ownerId: req.user.id
    });

    if (count >= 3 && req.user.email !== ADMIN) {
      return res.status(403).json({
        error: "Maximum 3 applications allowed."
      });
    }

    const name = cleanName(req.body.name);
    const suffix = crypto.randomBytes(3).toString("hex");

    const herokuName =
      (name || "miyora-app").slice(0, 18) + "-" + suffix;

    const created = await herokuRequest("/apps", "POST", {
      app: {
        name: herokuName,
        region: "us"
      }
    });

    try {
      await herokuRequest(
        `/apps/${created.name}/buildpack-installations`,
        "PUT",
        {
          updates: [{
            buildpack: {
              url: BUILD_PACKS[language]
            },
            position: 1
          }]
        }
      );
    } catch (error) {
      console.log("Buildpack warning:", error.message);
    }

    const record = {
      ownerId: req.user.id,
      ownerEmail: req.user.email,
      name: name || herokuName,
      herokuName: created.name,
      language,
      status: "created",
      url: `https://${created.name}.herokuapp.com`,
      createdAt: new Date()
    };

    const saved = await hostedApps.insertOne(record);

    res.json({
      success: true,
      app: {
        id: saved.insertedId,
        name: record.name,
        herokuName: record.herokuName,
        language,
        status: record.status,
        url: record.url
      }
    });

  } catch (error) {
    res.status(502).json({
      error: error.message
    });
  }
});

/* DEPLOY PUBLIC SOURCE ARCHIVE */

app.post("/api/apps/:id/deploy", auth, async (req, res) => {
  try {
    const id = new ObjectId(req.params.id);

    const filter = req.user.email === ADMIN
      ? { _id: id }
      : { _id: id, ownerId: req.user.id };

    const record = await hostedApps.findOne(filter);

    if (!record) {
      return res.status(404).json({
        error: "App not found."
      });
    }

    const sourceUrl = String(req.body.sourceUrl || "").trim();

    if (!/^https:\/\/.+/i.test(sourceUrl)) {
      return res.status(400).json({
        error: "A public HTTPS source archive URL is required."
      });
    }

    const build = await herokuRequest(
      `/apps/${record.herokuName}/builds`,
      "POST",
      {
        source_blob: {
          url: sourceUrl
        }
      }
    );

    await hostedApps.updateOne(
      { _id: id },
      {
        $set: {
          status: "building",
          lastBuildId: build.id,
          updatedAt: new Date()
        }
      }
    );

    res.json({
      success: true,
      buildId: build.id,
      status: build.status || "pending"
    });

  } catch (error) {
    res.status(502).json({
      error: error.message
    });
  }
});

/* APP ACTIONS */

app.post("/api/apps/:id/action", auth, async (req, res) => {
  try {
    const id = new ObjectId(req.params.id);

    const filter = req.user.email === ADMIN
      ? { _id: id }
      : { _id: id, ownerId: req.user.id };

    const record = await hostedApps.findOne(filter);

    if (!record) {
      return res.status(404).json({
        error: "App not found."
      });
    }

    const action = req.body.action;

    if (action === "restart") {
      await herokuRequest(
        `/apps/${record.herokuName}/dynos`,
        "DELETE"
      );

      await hostedApps.updateOne(
        { _id: id },
        { $set: { status: "restarting" } }
      );

      return res.json({
        success: true,
        message: "Restart requested."
      });
    }

    if (action === "refresh") {
      const remote = await herokuRequest(
        `/apps/${record.herokuName}`
      );

      const status = remote.maintenance
        ? "maintenance"
        : "available";

      await hostedApps.updateOne(
        { _id: id },
        { $set: { status } }
      );

      return res.json({
        success: true,
        status
      });
    }

    if (action === "delete") {
      await herokuRequest(
        `/apps/${record.herokuName}`,
        "DELETE"
      );

      await hostedApps.deleteOne({ _id: id });

      return res.json({
        success: true,
        message: "Application deleted."
      });
    }

    res.status(400).json({
      error: "Unknown action."
    });

  } catch (error) {
    res.status(502).json({
      error: error.message
    });
  }
});

/* ADMIN OVERVIEW */

app.get("/api/admin/overview", auth, adminOnly, async (req, res) => {
  const [totalUsers, totalApps, recentUsers] = await Promise.all([
    users.countDocuments(),
    hostedApps.countDocuments(),
    users.find(
      {},
      { projection: { passwordHash: 0 } }
    ).sort({ createdAt: -1 }).limit(8).toArray()
  ]);

  res.json({
    totalUsers,
    totalApps,
    recentUsers: recentUsers.map(u => ({
      name: u.name,
      email: u.email,
      createdAt: u.createdAt
    }))
  });
});

/* DATABASE + SERVER */

async function start() {
  const client = new MongoClient(MONGODB_URI);

  await client.connect();

  const db = client.db();

  users = db.collection("users");
  hostedApps = db.collection("hosted_apps");

  await users.createIndex(
    { email: 1 },
    { unique: true }
  );

  await hostedApps.createIndex(
    { herokuName: 1 },
    { unique: true }
  );

  await hostedApps.createIndex({
    ownerId: 1,
    createdAt: -1
  });

  app.listen(PORT, () => {
    console.log("MIYORA CLOUD running on port " + PORT);
  });
}

start().catch(error => {
  console.error("Database connection failed:", error.message);
  process.exit(1);
});
