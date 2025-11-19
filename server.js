const express = require("express");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const swaggerUi = require("swagger-ui-express");
const swaggerJSDoc = require("swagger-jsdoc");

const app = express();
app.use(express.json());

// ==== CONFIG ====
const JWT_SECRET = "change_this_secret_in_env"; // in real app use process.env.JWT_SECRET
const PORT = 3000;

// Fake "database"
const USERS = [{ id: 1, username: "testuser", password: "password123" }];

// ==== RATE LIMIT FOR /login ====
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    message: "Too many login attempts. Please try again later.",
  },
});

// ==== JWT AUTH MIDDLEWARE ====
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1]; // "Bearer <token>"

  if (!token) {
    return res.status(401).json({ message: "Missing Authorization header" });
  }

  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) {
      return res.status(401).json({ message: "Invalid or expired token" });
    }
    req.user = payload;
    next();
  });
}

// ==== OPENAPI / SWAGGER CONFIG ====
const swaggerOptions = {
  definition: {
    openapi: "3.0.3",
    info: {
      title: "Login API Example",
      version: "1.0.0",
      description: "Example API with /login, JWT token, and rate limiting.",
    },
    servers: [
      {
        url: "http://localhost:" + PORT,
      },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "JWT",
        },
      },
      schemas: {
        LoginRequest: {
          type: "object",
          required: ["username", "password"],
          properties: {
            username: { type: "string", example: "testuser" },
            password: {
              type: "string",
              format: "password",
              example: "password123",
            },
          },
        },
        LoginResponse: {
          type: "object",
          properties: {
            token: {
              type: "string",
              description: "JWT access token",
              example: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
            },
            tokenType: {
              type: "string",
              example: "Bearer",
            },
            expiresIn: {
              type: "integer",
              description: "Expiration time in seconds",
              example: 3600,
            },
          },
        },
        ErrorResponse: {
          type: "object",
          properties: {
            message: { type: "string", example: "Something went wrong" },
          },
        },
      },
    },
  },
  apis: ["./server.js"], // JSDoc is in this file
};

const swaggerSpec = swaggerJSDoc(swaggerOptions);
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(swaggerSpec));

/**
 * @openapi
 * /login:
 *   post:
 *     tags:
 *       - Auth
 *     summary: User login
 *     description: >
 *       Authenticates a user with username and password and returns a JWT access token.
 *       The token must be sent in the Authorization header as `Bearer <token>` for protected endpoints.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/LoginRequest'
 *           examples:
 *             validLogin:
 *               summary: Example valid login
 *               value:
 *                 username: "testuser"
 *                 password: "password123"
 *     responses:
 *       200:
 *         description: Successful login, token returned
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/LoginResponse'
 *       400:
 *         description: Missing or invalid request body
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/ErrorResponse'
 *       401:
 *         description: Invalid username or password
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/ErrorResponse'
 *       429:
 *         description: Too many login attempts (rate limit exceeded)
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/ErrorResponse'
 */
app.post("/login", loginLimiter, (req, res) => {
  const { username, password } = req.body;

  if (typeof username !== "string" || typeof password !== "string") {
    return res
      .status(400)
      .json({ message: "username and password are required" });
  }

  const user = USERS.find(
    (u) => u.username === username && u.password === password
  );

  if (!user) {
    return res.status(401).json({ message: "Invalid username or password" });
  }

  const expiresInSeconds = 60 * 60; // 1 hour
  const token = jwt.sign(
    {
      sub: user.id,
      username: user.username,
    },
    JWT_SECRET,
    { expiresIn: expiresInSeconds }
  );

  return res.status(200).json({
    token,
    tokenType: "Bearer",
    expiresIn: expiresInSeconds,
  });
});

/**
 * @openapi
 * /profile:
 *   get:
 *     tags:
 *       - User
 *     summary: Get current user profile
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Profile of the authenticated user
 *       401:
 *         description: Missing or invalid token
 */
app.get("/profile", authenticateToken, (req, res) => {
  res.json({
    message: "This is a protected route",
    user: req.user,
  });
});

app.get("/", (req, res) => {
  res.json({ message: "API is running" });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
  console.log(`Swagger docs at http://localhost:${PORT}/api-docs`);
});
