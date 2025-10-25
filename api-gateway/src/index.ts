import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { createProxyMiddleware } from 'http-proxy-middleware';
import jwt from 'jsonwebtoken';
import { initTracer, logRequest } from './utils/tracing';
import logger from './utils/logger';


const app = express();
const PORT = process.env.PORT || 3000;

// Initialize tracing
initTracer('api-gateway');

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());

// Rate limiting
const limiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS || '900000'),
  max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS || '100'),
  message: {
    success: false,
    error: {
      code: 'RATE_LIMIT_EXCEEDED',
      message: 'Too manu requests, please try again later.'
    }
  }
});
app.use(limiter);


app.use((req, res, next) => {
  const requestId = req.headers['x-request-id'] as string || require('uuid').v4();
  req.headers['x-request-id'] = requestId;
  
  logRequest(req);
  next();
});

// JWT 
const authenticateToken = (req: any, res: any, next: any) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({
      success: false,
      error: {
        code: 'UNAUTHORIZED',
        message: 'Access token required'
      }
    });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET!);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(403).json({
      success: false,
      error: {
        code: 'INVALID_TOKEN',
        message: 'Invalid or expired token'
      }
    });
  }
};

// Public routes
app.use('/v1/users', createProxyMiddleware({
  target: process.env.USERS_SERVICE_URL!,
  changeOrigin: true,
  pathRewrite: {
    '^/v1/users': '/v1'
  },
  onProxyReq: (proxyReq, req) => {
    if (req.headers['x-request-id']) {
      proxyReq.setHeader('x-request-id', req.headers['x-request-id']);
    }
  }
}));

// Protected routes
app.use('/v1/orders', authenticateToken, createProxyMiddleware({
  target: process.env.ORDERS_SERVICE_URL!,
  changeOrigin: true,
  pathRewrite: {
    '^/v1/orders': '/v1'
  },
  onProxyReq: (proxyReq, req) => {
    if (req.headers['x-request-id']) {
      proxyReq.setHeader('x-request-id', req.headers['x-request-id']);
    }
  }
}));

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    success: true, 
    data: { 
      status: 'OK', 
      service: 'api-gateway',
      timestamp: new Date().toISOString()
    } 
  });
});

app.listen(PORT, () => {
  logger.info(`API Gateway running on port ${PORT}`);
});