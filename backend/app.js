import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import crypto from 'crypto';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import lusca from 'lusca';
import dotenv from 'dotenv';
import authRoutes from './routes/authRoutes.js';
import telemetryRoutes from './routes/telemetryRoutes.js';
import threatIntelRoutes from './routes/threatIntelRoutes.js';
import adminRoutes from './routes/adminRoutes.js';
import analyticsRoutes from './routes/analyticsRoutes.js';
import scannerRoutes from './routes/scannerRoutes.js';
import aiRoutes from './routes/aiRoutes.js';
import syncRoutes from './routes/syncRoutes.js';
import securityRoutes from './routes/securityRoutes.js';
import { getSystemHealth } from './services/supervisorService.js';
import { apiLimiter, authLimiter } from './middleware/rateLimiter.js';
import logger from './utils/logger.js';

dotenv.config();

const app = express();

// Security Middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      ...helmet.contentSecurityPolicy.getDefaultDirectives(),
      "connect-src": ["'self'", "http://localhost:*", "ws://localhost:*", "https://generativelanguage.googleapis.com", "https://www.virustotal.com", "https://mb-api.abuse.ch", "https://otx.alienvault.com"],
    },
  },
}));

// Global Rate Limiter
app.use('/api', apiLimiter);

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:5173,http://localhost:4173,http://127.0.0.1:5173,http://127.0.0.1:4173')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);

app.use((req, res, next) => {
  logger.info({ method: req.method, url: req.url, origin: req.headers.origin }, 'Incoming Request');
  next();
});

app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (like mobile apps or curl)
    if (!origin) return callback(null, true);
    let isLocalOrigin = false;
    try {
      const parsed = new URL(origin);
      isLocalOrigin =
        (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
    } catch {
      isLocalOrigin = false;
    }
    if (ALLOWED_ORIGINS.includes(origin) || isLocalOrigin) {
      callback(null, true);
    } else {
      logger.warn({ origin }, 'CORS Blocked');
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(morgan('dev'));
app.use(express.json({ limit: '1mb' }));
const EPHEMERAL_CSRF_FALLBACK = crypto.randomBytes(32).toString('hex');
if (process.env.NODE_ENV === 'production' && !process.env.CSRF_SECRET && !process.env.JWT_SECRET) {
  throw new Error('FATAL: CSRF_SECRET or JWT_SECRET must be set in production');
}
const CSRF_SECRET = process.env.CSRF_SECRET || process.env.JWT_SECRET || EPHEMERAL_CSRF_FALLBACK;
const csrfCookieName = process.env.NODE_ENV === 'production' ? '__Host-sf.x-csrf-token' : 'sf.x-csrf-token';
const csrfOptions = {
  cookie: {
    name: csrfCookieName,
    options: {
      sameSite: 'strict',
      path: '/',
      secure: process.env.NODE_ENV === 'production',
    },
  },
  impl: {
    create(req) {
      const existing = req.cookies?.[csrfCookieName];
      if (typeof existing === 'string') {
        try {
          jwt.verify(existing, CSRF_SECRET, { algorithms: ['HS256'], issuer: 'sentinelgrid-csrf' });
          return { secret: CSRF_SECRET, token: existing };
        } catch {
          /* mint fresh token below */
        }
      }
      const token = jwt.sign({ n: crypto.randomBytes(16).toString('hex') }, CSRF_SECRET, {
        expiresIn: '12h',
        issuer: 'sentinelgrid-csrf',
        algorithm: 'HS256',
      });
      return { secret: CSRF_SECRET, token };
    },
    validate(req, presented) {
      if (req.headers.authorization?.startsWith('Bearer ') && !req.cookies?.sg_refresh_token) return true;
      if (!req.cookies?.sg_refresh_token && (req.path === '/api/auth/login' || req.path === '/api/auth/register')) {
        return true;
      }
      const cookieTok = req.cookies?.[csrfCookieName];
      if (typeof cookieTok !== 'string' || typeof presented !== 'string') return false;
      const cookieBuf = Buffer.from(cookieTok, 'utf8');
      const presentedBuf = Buffer.from(presented, 'utf8');
      if (cookieBuf.length !== presentedBuf.length) return false;
      if (!crypto.timingSafeEqual(cookieBuf, presentedBuf)) return false;
      try {
        jwt.verify(presented, CSRF_SECRET, { algorithms: ['HS256'], issuer: 'sentinelgrid-csrf' });
        return true;
      } catch {
        return false;
      }
    },
  },
};

app.use(cookieParser());
app.use(lusca.csrf(csrfOptions));
app.get('/api/csrf-token', (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Routes
app.use('/api/auth', authLimiter, authRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/analytics', analyticsRoutes);
app.use('/api/scanner', scannerRoutes);
app.use('/api/ai', aiRoutes);
app.use('/api/sync', syncRoutes);
app.use('/api/security', securityRoutes);
app.use('/api/threat-intel', threatIntelRoutes);
app.use('/api', telemetryRoutes);

// Health Check
app.get('/health', (req, res) => {
  const supervisorHealth = getSystemHealth();
  res.json({ 
    status: 'ok', 
    uptime: process.uptime(), 
    ts: Date.now(),
    supervisor: supervisorHealth 
  });
});

// 404 Handler
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Error handling
app.use((err, req, res, next) => {
  logger.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

export default app;
