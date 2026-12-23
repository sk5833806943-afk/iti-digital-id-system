
const express = require("express");
const mongoose = require("mongoose");
const session = require("express-session");
const MongoStore = require("connect-mongo");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const crypto = require("crypto");
require("dotenv").config();

const app = express();
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;

const MONGODB_URI = process.env.MONGODB_URI;
const SESSION_SECRET = process.env.SESSION_SECRET;
const ADMIN_USERNAME = process.env.ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: true }));

app.use("/api/", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: true,
  legacyHeaders: false
}));

// Student Database Model
const studentSchema = new mongoose.Schema({
  studentId: {
    type: String,
    unique: true,
    required: true
  },
  name: {
    type: String,
    required: true,
    trim: true
  },
  email: {
    type: String,
    required: true,
    unique: true,
    lowercase: true,
    trim: true
  },
  password: {
    type: String,
    required: true,
    select: false
  },
  roll: {
    type: String,
    required: true,
    unique: true,
    trim: true
  },
  trade: {
    type: String,
    required: true
  },
  institute: {
    type: String,
    required: true
  },
  session: {
    type: String,
    required: true
  },
  createdAt: {
    type: Date,
    default: Date.now
  }
});

const Student = mongoose.model("Student", studentSchema);

// Session Setup
app.use(session({
  name: "iti.sid",
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  store: MongoStore.create({
    mongoUrl: MONGODB_URI,
    collectionName: "sessions"
  }),
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 24 * 60 * 60 * 1000
  }
}));

// Authentication Middleware
function requireStudent(req, res, next) {
  if (req.session.user && req.session.user.role === "student") {
    return next();
  }
  return res.status(401).json({
    message: "Please login as a student."
  });
}

function requireAdmin(req, res, next) {
  if (req.session.user && req.session.user.role === "admin") {
    return next();
  }
  return res.status(401).json({
    message: "Admin login required."
  });
}

// Safe Student Details
function publicStudent(student) {
  return {
    studentId: student.studentId,
    name: student.name,
    email: student.email,
    roll: student.roll,
    trade: student.trade,
    institute: student.institute,
    session: student.session,
    createdAt: student.createdAt
  };
}

// Home Page
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// Student Registration
app.post("/api/students/register", async (req, res) => {
  try {
    const {
      name, email, password,
      roll, trade, institute, session: studentSession
    } = req.body;

    if (!name || !email || !password ||
        !roll || !trade || !institute || !studentSession) {
      return res.status(400).json({
        message: "Please fill all required fields."
      });
    }

    if (String(password).length < 8) {
      return res.status(400).json({
        message: "Password must be at least 8 characters."
      });
    }

    const existing = await Student.findOne({
      $or: [
        { email: String(email).trim().toLowerCase() },
        { roll: String(roll).trim() }
      ]
    });

    if (existing) {
      return res.status(409).json({
        message: "Email or Roll Number already registered."
      });
    }

    const hashedPassword = await bcrypt.hash(password, 12);

    const student = await Student.create({
      studentId: "ITI-" + crypto.randomBytes(5).toString("hex").toUpperCase(),
      name,
      email,
      password: hashedPassword,
      roll,
      trade,
      institute,
      session: studentSession
    });

    res.status(201).json({
      message: "Student registered successfully.",
      student: publicStudent(student)
    });

  } catch (error) {
    console.error("Registration error:", error.message);

    if (error.code === 11000) {
      return res.status(409).json({
        message: "Email or Roll Number already exists."
      });
    }

    res.status(500).json({
      message: "Registration failed."
    });
  }
});

// Student Login
app.post("/api/students/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password required."
      });
    }

    const student = await Student.findOne({
      email: String(email).trim().toLowerCase()
    }).select("+password");

    if (!student || !(await bcrypt.compare(password, student.password))) {
      return res.status(401).json({
        message: "Invalid email or password."
      });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({
          message: "Login session failed."
        });
      }

      req.session.user = {
        id: student._id.toString(),
        role: "student"
      };

      req.session.save((saveError) => {
        if (saveError) {
          return res.status(500).json({
            message: "Unable to save session."
          });
        }

        res.json({
          message: "Login successful.",
          student: publicStudent(student)
        });
      });
    });

  } catch (error) {
    console.error("Student login error:", error.message);
    res.status(500).json({
      message: "Login failed."
    });
  }
});

// Admin Login
app.post("/api/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (
      !ADMIN_USERNAME ||
      !ADMIN_PASSWORD ||
      username !== ADMIN_USERNAME ||
      typeof password !== "string"
    ) {
      return res.status(401).json({
        message: "Invalid username or password."
      });
    }

    const supplied = Buffer.from(password);
    const expected = Buffer.from(ADMIN_PASSWORD);

    if (
      supplied.length !== expected.length ||
      !crypto.timingSafeEqual(supplied, expected)
    ) {
      return res.status(401).json({
        message: "Invalid username or password."
      });
    }

    req.session.regenerate((error) => {
      if (error) {
        return res.status(500).json({
          message: "Admin session failed."
        });
      }

      req.session.user = {
        id: "admin",
        role: "admin"
      };

      req.session.save((saveError) => {
        if (saveError) {
          return res.status(500).json({
            message: "Unable to save admin session."
          });
        }

        res.json({
          message: "Admin login successful."
        });
      });
    });

  } catch (error) {
    console.error("Admin login error:", error.message);
    res.status(500).json({
      message: "Admin login failed."
    });
  }
});

// Current User
app.get("/api/auth/me", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      loggedIn: false
    });
  }

  res.json({
    loggedIn: true,
    user: req.session.user
  });
});

// Student Profile
app.get("/api/students/me", requireStudent, async (req, res) => {
  try {
    const student = await Student.findById(req.session.user.id);

    if (!student) {
      return res.status(404).json({
        message: "Student not found."
      });
    }

    res.json(publicStudent(student));

  } catch (error) {
    res.status(500).json({
      message: "Unable to load profile."
    });
  }
});

// Admin Student List
app.get("/api/admin/students", requireAdmin, async (req, res) => {
  try {
    const students = await Student.find()
      .select("-password")
      .sort({ createdAt: -1 });

    res.json(students.map(publicStudent));

  } catch (error) {
    res.status(500).json({
      message: "Unable to load students."
    });
  }
});

// Student ID Verification
app.get("/api/verify/:studentId", async (req, res) => {
  try {
    const student = await Student.findOne({
      studentId: req.params.studentId
    });

    if (!student) {
      return res.status(404).json({
        verified: false,
        message: "Student ID not found."
      });
    }

    res.json({
      verified: true,
      student: publicStudent(student)
    });

  } catch (error) {
    res.status(500).json({
      message: "Verification failed."
    });
  }
});

// Logout
app.post("/api/auth/logout", (req, res) => {
  req.session.destroy((error) => {
    if (error) {
      return res.status(500).json({
        message: "Logout failed."
      });
    }

    res.clearCookie("iti.sid");

    res.json({
      message: "Logged out successfully."
    });
  });
});

// Static Files
app.use(express.static(path.join(__dirname, "public")));

// Health Check
app.get("/api/health", (req, res) => {
  res.json({
    app: "ITI Digital ID System",
    server: "online",
    database: mongoose.connection.readyState === 1
      ? "connected"
      : "disconnected"
  });
});

// Start Server
async function startServer() {
  try {
    if (!MONGODB_URI || !SESSION_SECRET ||
        !ADMIN_USERNAME || !ADMIN_PASSWORD) {
      throw new Error("Required environment variables are missing.");
    }

    await mongoose.connect(MONGODB_URI);

    console.log("MongoDB connected successfully.");

    app.listen(PORT, () => {
      console.log(`ITI Digital ID Server running on port ${PORT}`);
    });

  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
