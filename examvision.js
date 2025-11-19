  // ============================================
// FOLDER STRUCTURE:
// ============================================
// /server
// ├── /controllers
// │   ├── authController.js
// │   ├── examController.js
// │   ├── uploadController.js
// │   └── adminController.js
// ├── /models
// │   ├── User.js
// │   └── Session.js
// ├── /routes
// │   ├── authRoutes.js
// │   ├── examRoutes.js
// │   ├── uploadRoutes.js
// │   └── adminRoutes.js
// ├── /utils
// │   ├── aiAnalyzer.js
// │   └── authMiddleware.js
// ├── /uploads
// │   ├── /id-cards
// │   └── /frames
// ├── server.js
// ├── config.js
// └── package.json

// ============================================
// FILE: package.json
// ============================================
{
  "name": "examvision-backend",
  "version": "1.0.0",
  "description": "AI Exam Proctoring System Backend",
  "main": "server.js",
  "scripts": {
    "start": "node server.js",
    "dev": "nodemon server.js"
  },
  "dependencies": {
    "express": "^4.18.2",
    "mongoose": "^7.6.3",
    "bcrypt": "^5.1.1",
    "jsonwebtoken": "^9.0.2",
    "multer": "^1.4.5-lts.1",
    "cors": "^2.8.5",
    "dotenv": "^16.3.1",
    "express-rate-limit": "^7.1.1",
    "helmet": "^7.0.0",
    "express-mongo-sanitize": "^2.2.0"
  },
  "devDependencies": {
    "nodemon": "^3.0.1"
  }
}

// ============================================
// FILE: config.js
// ============================================
require('dotenv').config();

module.exports = {
  PORT: process.env.PORT || 5000,
  MONGO_URI: process.env.MONGO_URI || 'mongodb://localhost:27017/examvision',
  JWT_SECRET: process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-in-production',
  JWT_EXPIRE: '2h',
  UPLOAD_PATH: './uploads',
  ID_CARD_PATH: './uploads/id-cards',
  FRAMES_PATH: './uploads/frames',
  MAX_FILE_SIZE: 5 * 1024 * 1024, // 5MB
  ALLOWED_IMAGE_TYPES: ['image/jpeg', 'image/jpg', 'image/png']
};

// ============================================
// FILE: server.js
// ============================================
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const mongoSanitize = require('express-mongo-sanitize');
const path = require('path');
const fs = require('fs');
const config = require('./config');

// Import routes
const authRoutes = require('./routes/authRoutes');
const uploadRoutes = require('./routes/uploadRoutes');
const examRoutes = require('./routes/examRoutes');
const adminRoutes = require('./routes/adminRoutes');

const app = express();

// Create upload directories if they don't exist
const createUploadDirs = () => {
  const dirs = [
    config.UPLOAD_PATH,
    config.ID_CARD_PATH,
    config.FRAMES_PATH
  ];
  
  dirs.forEach(dir => {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  });
};

createUploadDirs();

// Middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));
app.use(mongoSanitize());

// Serve static files
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/upload', uploadRoutes);
app.use('/api/exam', examRoutes);
app.use('/api/admin', adminRoutes);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'ExamVision Backend Running' });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(err.status || 500).json({
    success: false,
    message: err.message || 'Internal Server Error'
  });
});

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: 'Route not found'
  });
});

// Connect to MongoDB and start server
mongoose.connect(config.MONGO_URI)
  .then(() => {
    console.log('✅ MongoDB Connected');
    app.listen(config.PORT, () => {
      console.log(`🚀 Server running on port ${config.PORT}`);
    });
  })
  .catch(err => {
    console.error('❌ MongoDB connection error:', err);
    process.exit(1);
  });

// ============================================
// FILE: models/User.js
// ============================================
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const userSchema = new mongoose.Schema({
  name: {
    type: String,
    required: [true, 'Name is required'],
    trim: true
  },
  email: {
    type: String,
    required: [true, 'Email is required'],
    unique: true,
    lowercase: true,
    trim: true
  },
  password: {
    type: String,
    required: [true, 'Password is required'],
    minlength: 6
  },
  idCard: {
    filename: String,
    path: String,
    uploadedAt: Date
  },
  createdAt: {
    type: Date,
    default: Date.now
  }
});

// Hash password before saving
userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  
  try {
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
    next();
  } catch (error) {
    next(error);
  }
});

// Compare password method
userSchema.methods.comparePassword = async function(candidatePassword) {
  return await bcrypt.compare(candidatePassword, this.password);
};

module.exports = mongoose.model('User', userSchema);

// ============================================
// FILE: models/Session.js
// ============================================
const mongoose = require('mongoose');

const suspiciousActivitySchema = new mongoose.Schema({
  type: {
    type: String,
    enum: ['no_face', 'multiple_faces', 'looking_away', 'suspicious_movement', 'normal'],
    required: true
  },
  message: {
    type: String,
    required: true
  },
  timestamp: {
    type: Date,
    default: Date.now
  },
  framePath: String
});

const sessionSchema = new mongoose.Schema({
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  sessionId: {
    type: String,
    required: true,
    unique: true
  },
  startedAt: {
    type: Date,
    default: Date.now
  },
  completedAt: {
    type: Date
  },
  totalAlerts: {
    type: Number,
    default: 0
  },
  suspiciousActivities: [suspiciousActivitySchema],
  frames: [{
    path: String,
    timestamp: {
      type: Date,
      default: Date.now
    }
  }],
  status: {
    type: String,
    enum: ['active', 'completed', 'terminated'],
    default: 'active'
  }
});

module.exports = mongoose.model('Session', sessionSchema);

// ============================================
// FILE: utils/authMiddleware.js
// ============================================
const jwt = require('jsonwebtoken');
const config = require('../config');

const authMiddleware = (req, res, next) => {
  try {
    // Get token from header
    const token = req.header('Authorization')?.replace('Bearer ', '');
    
    if (!token) {
      return res.status(401).json({
        success: false,
        message: 'No token provided, authorization denied'
      });
    }

    // Verify token
    const decoded = jwt.verify(token, config.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    res.status(401).json({
      success: false,
      message: 'Token is invalid or expired'
    });
  }
};

module.exports = authMiddleware;

// ============================================
// FILE: utils/aiAnalyzer.js
// ============================================
/**
 * Mock AI Proctoring Analyzer
 * This simulates AI detection for demo purposes
 * In production, integrate with actual ML models (TensorFlow, OpenCV, etc.)
 */

const analyzeFrame = (base64Frame) => {
  // Simulate analysis delay
  const analysisResults = [
    {
      alert: false,
      type: 'normal',
      message: 'Everything Normal - Face detected correctly'
    },
    {
      alert: false,
      type: 'normal',
      message: 'Face detected correctly'
    },
    {
      alert: false,
      type: 'normal',
      message: 'Exam proceeding normally'
    },
    {
      alert: true,
      type: 'no_face',
      message: 'No Face Detected - Please stay in frame'
    },
    {
      alert: true,
      type: 'multiple_faces',
      message: 'Multiple Faces Detected - Ensure you are alone'
    },
    {
      alert: true,
      type: 'looking_away',
      message: 'Looking Away Detected - Keep eyes on screen'
    },
    {
      alert: true,
      type: 'suspicious_movement',
      message: 'Suspicious Movement Detected'
    }
  ];

  // Weighted random selection (70% normal, 30% alerts)
  const random = Math.random();
  let selectedResult;

  if (random < 0.7) {
    // 70% chance of normal
    selectedResult = analysisResults[Math.floor(Math.random() * 3)];
  } else {
    // 30% chance of alert
    selectedResult = analysisResults[3 + Math.floor(Math.random() * 4)];
  }

  return selectedResult;
};

module.exports = { analyzeFrame };

// ============================================
// FILE: controllers/authController.js
// ============================================
const User = require('../models/User');
const jwt = require('jsonwebtoken');
const config = require('../config');

// Generate JWT Token
const generateToken = (userId) => {
  return jwt.sign({ userId }, config.JWT_SECRET, {
    expiresIn: config.JWT_EXPIRE
  });
};

// Signup Controller
exports.signup = async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // Validation
    if (!name || !email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Please provide name, email, and password'
      });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: 'Email already registered'
      });
    }

    // Create new user
    const user = new User({
      name,
      email,
      password
    });

    await user.save();

    // Generate token
    const token = generateToken(user._id);

    res.status(201).json({
      success: true,
      message: 'User registered successfully',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error creating user',
      error: error.message
    });
  }
};

// Login Controller
exports.login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Please provide email and password'
      });
    }

    // Find user
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // Check password
    const isPasswordValid = await user.comparePassword(password);
    if (!isPasswordValid) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // Generate token
    const token = generateToken(user._id);

    res.status(200).json({
      success: true,
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        idCard: user.idCard
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error logging in',
      error: error.message
    });
  }
};

// ============================================
// FILE: controllers/uploadController.js
// ============================================
const User = require('../models/User');
const multer = require('multer');
const path = require('path');
const config = require('../config');

// Configure multer storage
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, config.ID_CARD_PATH);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    cb(null, `idcard-${req.user.userId}-${uniqueSuffix}${path.extname(file.originalname)}`);
  }
});

// File filter
const fileFilter = (req, file, cb) => {
  if (config.ALLOWED_IMAGE_TYPES.includes(file.mimetype)) {
    cb(null, true);
  } else {
    cb(new Error('Invalid file type. Only JPEG, JPG, and PNG are allowed.'), false);
  }
};

// Multer upload configuration
const upload = multer({
  storage: storage,
  limits: {
    fileSize: config.MAX_FILE_SIZE
  },
  fileFilter: fileFilter
});

// Upload ID Card Controller
exports.uploadIdCard = async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        success: false,
        message: 'No file uploaded'
      });
    }

    // Update user with ID card info
    const user = await User.findById(req.user.userId);
    if (!user) {
      return res.status(404).json({
        success: false,
        message: 'User not found'
      });
    }

    const fileUrl = `/uploads/id-cards/${req.file.filename}`;

    user.idCard = {
      filename: req.file.filename,
      path: fileUrl,
      uploadedAt: new Date()
    };

    await user.save();

    res.status(200).json({
      success: true,
      message: 'ID card uploaded successfully',
      file: {
        filename: req.file.filename,
        url: fileUrl
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error uploading ID card',
      error: error.message
    });
  }
};

// Export multer middleware
exports.uploadMiddleware = upload.single('idCard');

// ============================================
// FILE: controllers/examController.js
// ============================================
const Session = require('../models/Session');
const { analyzeFrame } = require('../utils/aiAnalyzer');
const fs = require('fs');
const path = require('path');
const config = require('../config');
const { v4: uuidv4 } = require('crypto');

// Generate unique session ID
const generateSessionId = () => {
  return `session-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
};

// Start Exam Controller
exports.startExam = async (req, res) => {
  try {
    const userId = req.user.userId;

    // Check if user has active session
    const activeSession = await Session.findOne({
      userId,
      status: 'active'
    });

    if (activeSession) {
      return res.status(400).json({
        success: false,
        message: 'You already have an active exam session',
        sessionId: activeSession.sessionId
      });
    }

    // Create new session
    const sessionId = generateSessionId();
    const session = new Session({
      userId,
      sessionId,
      startedAt: new Date(),
      status: 'active'
    });

    await session.save();

    res.status(201).json({
      success: true,
      message: 'Exam session started',
      sessionId: session.sessionId,
      startedAt: session.startedAt
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error starting exam',
      error: error.message
    });
  }
};

// Submit Exam Controller
exports.submitExam = async (req, res) => {
  try {
    const { sessionId } = req.body;

    if (!sessionId) {
      return res.status(400).json({
        success: false,
        message: 'Session ID is required'
      });
    }

    const session = await Session.findOne({ sessionId, userId: req.user.userId });

    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found'
      });
    }

    if (session.status === 'completed') {
      return res.status(400).json({
        success: false,
        message: 'Exam already submitted'
      });
    }

    // Update session
    session.completedAt = new Date();
    session.status = 'completed';
    await session.save();

    res.status(200).json({
      success: true,
      message: 'Exam submitted successfully',
      session: {
        sessionId: session.sessionId,
        startedAt: session.startedAt,
        completedAt: session.completedAt,
        totalAlerts: session.totalAlerts,
        suspiciousActivities: session.suspiciousActivities.length
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error submitting exam',
      error: error.message
    });
  }
};

// Get Session Status Controller
exports.getSessionStatus = async (req, res) => {
  try {
    const { sessionId } = req.params;

    const session = await Session.findOne({ sessionId })
      .populate('userId', 'name email');

    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found'
      });
    }

    res.status(200).json({
      success: true,
      session: {
        sessionId: session.sessionId,
        user: session.userId,
        startedAt: session.startedAt,
        completedAt: session.completedAt,
        status: session.status,
        totalAlerts: session.totalAlerts,
        suspiciousActivitiesCount: session.suspiciousActivities.length,
        framesCount: session.frames.length
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error fetching session status',
      error: error.message
    });
  }
};

// Receive Webcam Frame Controller
exports.receiveFrame = async (req, res) => {
  try {
    const { sessionId, frame } = req.body;

    if (!sessionId || !frame) {
      return res.status(400).json({
        success: false,
        message: 'Session ID and frame data are required'
      });
    }

    // Find session
    const session = await Session.findOne({ sessionId, userId: req.user.userId });

    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found'
      });
    }

    if (session.status !== 'active') {
      return res.status(400).json({
        success: false,
        message: 'Session is not active'
      });
    }

    // Decode base64 and save frame
    const base64Data = frame.replace(/^data:image\/\w+;base64,/, '');
    const buffer = Buffer.from(base64Data, 'base64');
    
    const filename = `frame-${sessionId}-${Date.now()}.jpg`;
    const filepath = path.join(config.FRAMES_PATH, filename);
    
    fs.writeFileSync(filepath, buffer);

    const frameUrl = `/uploads/frames/${filename}`;

    // Analyze frame with AI
    const analysisResult = analyzeFrame(frame);

    // Add frame to session
    session.frames.push({
      path: frameUrl,
      timestamp: new Date()
    });

    // If alert detected, add to suspicious activities
    if (analysisResult.alert) {
      session.suspiciousActivities.push({
        type: analysisResult.type,
        message: analysisResult.message,
        timestamp: new Date(),
        framePath: frameUrl
      });
      session.totalAlerts += 1;
    }

    await session.save();

    res.status(200).json({
      success: true,
      alert: analysisResult.alert,
      type: analysisResult.type,
      message: analysisResult.message,
      frameUrl: frameUrl
    });
  } catch (error) {
    console.error('Frame processing error:', error);
    res.status(500).json({
      success: false,
      message: 'Error processing frame',
      error: error.message
    });
  }
};

// ============================================
// FILE: controllers/adminController.js
// ============================================
const Session = require('../models/Session');
const User = require('../models/User');

// Get All Sessions
exports.getAllSessions = async (req, res) => {
  try {
    const sessions = await Session.find()
      .populate('userId', 'name email idCard')
      .sort({ startedAt: -1 });

    res.status(200).json({
      success: true,
      count: sessions.length,
      sessions: sessions.map(session => ({
        sessionId: session.sessionId,
        user: session.userId,
        startedAt: session.startedAt,
        completedAt: session.completedAt,
        status: session.status,
        totalAlerts: session.totalAlerts,
        suspiciousActivitiesCount: session.suspiciousActivities.length,
        framesCount: session.frames.length
      }))
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error fetching sessions',
      error: error.message
    });
  }
};

// Get Single Session Details
exports.getSessionDetails = async (req, res) => {
  try {
    const { sessionId } = req.params;

    const session = await Session.findOne({ sessionId })
      .populate('userId', 'name email idCard createdAt');

    if (!session) {
      return res.status(404).json({
        success: false,
        message: 'Session not found'
      });
    }

    // Create timeline of events
    const timeline = session.suspiciousActivities.map(activity => ({
      type: activity.type,
      message: activity.message,
      timestamp: activity.timestamp,
      framePath: activity.framePath
    }));

    res.status(200).json({
      success: true,
      session: {
        sessionId: session.sessionId,
        user: session.userId,
        startedAt: session.startedAt,
        completedAt: session.completedAt,
        status: session.status,
        totalAlerts: session.totalAlerts,
        suspiciousActivities: session.suspiciousActivities,
        frames: session.frames,
        timeline: timeline.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp))
      }
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: 'Error fetching session details',
      error: error.message
    });
  }
};

// ============================================
// FILE: routes/authRoutes.js
// ============================================
const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');

// POST /api/auth/signup
router.post('/signup', authController.signup);

// POST /api/auth/login
router.post('/login', authController.login);

module.exports = router;

// ============================================
// FILE: routes/uploadRoutes.js
// ============================================
const express = require('express');
const router = express.Router();
const uploadController = require('../controllers/uploadController');
const authMiddleware = require('../utils/authMiddleware');

// POST /api/upload/id-card
router.post(
  '/id-card',
  authMiddleware,
  uploadController.uploadMiddleware,
  uploadController.uploadIdCard
);

module.exports = router;

// ============================================
// FILE: routes/examRoutes.js
// ============================================
const express = require('express');
const router = express.Router();
const examController = require('../controllers/examController');
const authMiddleware = require('../utils/authMiddleware');
const rateLimit = require('express-rate-limit');

// Rate limiter for frame endpoint (1 request per second per user)
const frameLimiter = rateLimit({
  windowMs: 1000, // 1 second
  max: 1,
  message: {
    success: false,
    message: 'Too many requests, please slow down'
  },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.user.userId // Rate limit per user
});

// POST /api/exam/start
router.post('/start', authMiddleware, examController.startExam);

// POST /api/exam/submit
router.post('/submit', authMiddleware, examController.submitExam);

// GET /api/exam/status/:sessionId
router.get('/status/:sessionId', authMiddleware, examController.getSessionStatus);

// POST /api/exam/frame (with rate limiting)
router.post('/frame', authMiddleware, frameLimiter, examController.receiveFrame);

module.exports = router;

// ============================================
// FILE: routes/adminRoutes.js
// ============================================
const express = require('express');
const router = express.Router();
const adminController = require('../controllers/adminController');
const authMiddleware = require('../utils/authMiddleware');

// GET /api/admin/sessions
router.get('/sessions', authMiddleware, adminController.getAllSessions);

// GET /api/admin/session/:sessionId
router.get('/session/:sessionId', authMiddleware, adminController.getSessionDetails);

module.exports = router;

// ============================================
// FILE: .env.example
// ============================================
PORT=5000
MONGO_URI=mongodb://localhost:27017/examvision
JWT_SECRET=your-super-secret-jwt-key-change-in-production
FRONTEND_URL=http://localhost:3000

// ============================================
// FILE: .gitignore
// ============================================
node_modules/
.env
uploads/
*.log

// ============================================
// INSTALLATION & RUN INSTRUCTIONS
// ============================================

/*
📦 INSTALLATION STEPS:

1. Create project directory:
   mkdir examvision-backend
   cd examvision-backend

2. Initialize npm and install dependencies:
   npm init -y
   npm install express mongoose bcrypt jsonwebtoken multer cors dotenv express-rate-limit helmet express-mongo-sanitize

3. Install dev dependencies:
   npm install --save-dev nodemon

4. Create folder structure:
   mkdir controllers models routes utils uploads
   mkdir uploads/id-cards uploads/frames

5. Copy all the files from this artifact into their respective locations

6. Create .env file:
   cp .env.example .env
   
7. Update .env with your MongoDB URI and other configs

8. Start MongoDB (if running locally):
   mongod

9. Run the server:
   npm start
   
   OR for development with auto-restart:
   npm run dev

🎯 API ENDPOINTS:

AUTH:
- POST /api/auth/signup
- POST /api/auth/login

UPLOAD:
- POST /api/upload/id-card (requires auth)

EXAM:
- POST /api/exam/start (requires auth)
- POST /api/exam/submit (requires auth)
- GET /api/exam/status/:sessionId (requires auth)
- POST /api/exam/frame (requires auth, rate limited)

ADMIN:
- GET /api/admin/sessions (requires auth)
- GET /api/admin/session/:sessionId (requires auth)

📝 TESTING WITH POSTMAN/CURL:

1. Signup:
   POST http://localhost:5000/api/auth/signup
   Body: { "name": "John Doe", "email": "john@example.com", "password": "password123" }

2. Login:
   POST http://localhost:5000/api/auth/login
   Body: { "email": "john@example.com", "password": "password123" }
   
3. Upload ID Card:
   POST http://localhost:5000/api/upload/id-card
   Headers: { "Authorization": "Bearer YOUR_JWT_TOKEN" }
   Body: FormData with "idCard" file

4. Start Exam:
   POST http://localhost:5000/api/exam/start
   Headers: { "Authorization": "Bearer YOUR_JWT_TOKEN" }

5. Send Frame:
   POST http://localhost:5000/api/exam/frame
   Headers: { "Authorization": "Bearer YOUR_JWT_TOKEN" }
   Body: { "sessionId": "session-xxx", "frame": "data:image/jpeg;base64,..." }

✅ FEATURES IMPLEMENTED:
✔