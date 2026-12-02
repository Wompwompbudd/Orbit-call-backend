
const express = require("express");
const http = require("http");
const WebSocket = require("ws");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ noServer: true });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

if (!JWT_SECRET || !DATABASE_URL) {
  throw new Error("Missing JWT_SECRET or DATABASE_URL");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes("localhost")
    ? false
    : { rejectUnauthorized: false },
});

app.use(cors({
  origin: process.env.CLIENT_URL
    ? process.env.CLIENT_URL.split(",")
    : true,
}));

app.use(express.json({ limit: "20kb" }));

const onlineUsers = new Map();

function createToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization;
  const token = header?.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({ error: "Login required" });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

function makeFriendCode() {
  return "ORBIT-" + Math.random()
    .toString(36)
    .slice(2, 8)
    .toUpperCase();
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      password TEXT NOT NULL,
      friend_code VARCHAR(20) UNIQUE NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS friendships (
      id SERIAL PRIMARY KEY,
      requester INTEGER REFERENCES users(id) ON DELETE CASCADE,
      receiver INTEGER REFERENCES users(id) ON DELETE CASCADE,
      status VARCHAR(20) DEFAULT 'pending',
      UNIQUE(requester, receiver)
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      sender INTEGER REFERENCES users(id) ON DELETE CASCADE,
      receiver INTEGER REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
}

app.get("/", (req, res) => {
  res.json({
    name: "Orbit Call API",
    status: "online",
    version: "1.0.0",
  });
});

app.post("/api/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_]{3,24}$/.test(username) ||
      typeof password !== "string" ||
      password.length < 8 ||
      password.length > 128
    ) {
      return res.status(400).json({
        error: "Use a 3-24 character username and password of at least 8 characters."
      });
    }

    const hashed = await bcrypt.hash(password, 12);
    let user;

    for (let attempt = 0; attempt < 5; attempt++) {
      try {
        const result = await pool.query(
          `INSERT INTO users (username, password, friend_code)
           VALUES ($1, $2, $3)
           RETURNING id, username, friend_code`,
          [username, hashed, makeFriendCode()]
        );
        user = result.rows[0];
        break;
      } catch (error) {
        if (error.code !== "23505") throw error;
        if (error.constraint?.includes("username")) {
          return res.status(409).json({
            error: "Username already exists"
          });
        }
      }
    }

    if (!user) {
      return res.status(500).json({
        error: "Could not generate a friend code"
      });
    }

    res.status(201).json({
      user,
      token: createToken(user),
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Registration failed" });
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const result = await pool.query(
      "SELECT * FROM users WHERE LOWER(username) = LOWER($1)",
      [username]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({
        error: "Incorrect username or password"
      });
    }

    res.json({
      user: {
        id: user.id,
        username: user.username,
        friend_code: user.friend_code,
      },
      token: createToken(user),
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/me", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, username, friend_code FROM users WHERE id = $1",
      [req.user.id]
    );

    res.json({ user: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: "Could not load account" });
  }
});

app.post("/api/friends/request", authenticate, async (req, res) => {
  try {
    const { friendCode } = req.body;

    const result = await pool.query(
      "SELECT id, username FROM users WHERE UPPER(friend_code) = UPPER($1)",
      [friendCode]
    );

    const friend = result.rows[0];

    if (!friend) {
      return res.status(404).json({ error: "Friend not found" });
    }

    if (friend.id === req.user.id) {
      return res.status(400).json({ error: "You cannot add yourself" });
    }

    await pool.query(
      `INSERT INTO friendships (requester, receiver)
       VALUES ($1, $2)
       ON CONFLICT (requester, receiver) DO NOTHING`,
      [req.user.id, friend.id]
    );

    res.json({ ok: true, friend });
  } catch (error) {
    res.status(500).json({ error: "Friend request failed" });
  }
});

app.post("/api/friends/respond", authenticate, async (req, res) => {
  try {
    const { requestId, accept } = req.body;

    const result = await pool.query(
      `UPDATE friendships
       SET status = $1
       WHERE id = $2 AND receiver = $3 AND status = 'pending'
       RETURNING id`,
      [accept ? "accepted" : "declined", requestId, req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "Request not found" });
    }

    res.json({ ok: true });
  } catch (error) {
    res.status(500).json({ error: "Could not respond to request" });
  }
});

app.get("/api/friends", authenticate, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.username, u.friend_code, f.id AS request_id, f.status
       FROM friendships f
       JOIN users u ON u.id =
         CASE WHEN f.requester = $1 THEN f.receiver ELSE f.requester END
       WHERE f.requester = $1 OR f.receiver = $1`,
      [req.user.id]
    );

    res.json({ friends: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Could not load friends" });
  }
});

app.get("/api/messages/:friendId", authenticate, async (req, res) => {
  try {
    const friendId = Number(req.params.friendId);

    const friendship = await pool.query(
      `SELECT id FROM friendships
       WHERE status = 'accepted'
       AND ((requester = $1 AND receiver = $2)
       OR (requester = $2 AND receiver = $1))`,
      [req.user.id, friendId]
    );

    if (!friendship.rowCount) {
      return res.status(403).json({ error: "You are not friends" });
    }

    const result = await pool.query(
      `SELECT id, sender, receiver, content, created_at
       FROM messages
       WHERE (sender = $1 AND receiver = $2)
       OR (sender = $2 AND receiver = $1)
       ORDER BY created_at ASC LIMIT 100`,
      [req.user.id, friendId]
    );

    res.json({ messages: result.rows });
  } catch (error) {
    res.status(500).json({ error: "Could not load messages" });
  }
});

app.post("/api/messages", authenticate, async (req, res) => {
  try {
    const { receiverId, content } = req.body;

    if (
      !Number.isInteger(Number(receiverId)) ||
      typeof content !== "string" ||
      !content.trim() ||
      content.length > 4000
    ) {
      return res.status(400).json({ error: "Invalid message" });
    }

    const friendship = await pool.query(
      `SELECT id FROM friendships
       WHERE status = 'accepted'
       AND ((requester = $1 AND receiver = $2)
       OR (requester = $2 AND receiver = $1))`,
      [req.user.id, receiverId]
    );

    if (!friendship.rowCount) {
      return res.status(403).json({ error: "You are not friends" });
    }

    const result = await pool.query(
      `INSERT INTO messages (sender, receiver, content)
       VALUES ($1, $2, $3) RETURNING *`,
      [req.user.id, receiverId, content.trim()]
    );

    res.status(201).json({ message: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: "Could not send message" });
  }
});

server.on("upgrade", (request, socket, head) => {
  const url = new URL(request.url, "http://localhost");

  if (url.pathname !== "/ws") {
    socket.destroy();
    return;
  }

  const token = url.searchParams.get("token");

  try {
    const user = jwt.verify(token, JWT_SECRET);

    wss.handleUpgrade(request, socket, head, ws => {
      ws.user = user;
      wss.emit("connection", ws);
    });
  } catch {
    socket.destroy();
  }
});

wss.on("connection", ws => {
  const userId = String(ws.user.id);

  if (!onlineUsers.has(userId)) {
    onlineUsers.set(userId, new Set());
  }

  onlineUsers.get(userId).add(ws);

  ws.send(JSON.stringify({ type: "connected" }));

  ws.on("message", async raw => {
    try {
      const message = JSON.parse(raw.toString());
      const allowed = [
        "call-offer",
        "call-answer",
        "ice-candidate",
        "call-decline",
        "call-busy",
        "call-end",
        "chat-message",
      ];

      if (!allowed.includes(message.type)) return;

      const targetId = Number(message.to);

      if (!Number.isInteger(targetId)) return;

      const friendship = await pool.query(
        `SELECT id FROM friendships
         WHERE status = 'accepted'
         AND ((requester = $1 AND receiver = $2)
         OR (requester = $2 AND receiver = $1))`,
        [ws.user.id, targetId]
      );

      if (!friendship.rowCount) return;

      const payload = JSON.stringify({
        ...message,
        from: ws.user.id,
        fromUsername: ws.user.username,
      });

      const recipients = onlineUsers.get(String(targetId)) || [];

      for (const recipient of recipients) {
        if (recipient.readyState === WebSocket.OPEN) {
          recipient.send(payload);
        }
      }
    } catch {
      ws.send(JSON.stringify({
        type: "error",
        error: "Invalid message",
      }));
    }
  });

  ws.on("close", () => {
    const sockets = onlineUsers.get(userId);
    if (!sockets) return;

    sockets.delete(ws);

    if (!sockets.size) {
      onlineUsers.delete(userId);
    }
  });
});

async function start() {
  await initializeDatabase();

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Orbit Call server running on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("Startup failed:", error);
  process.exit(1);
});
