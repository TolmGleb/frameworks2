import express from 'express';
import { Pool } from 'pg';
import { initTracer, logRequest } from './utils/tracing';
import logger from './utils/logger';
import { authenticateToken, authorizeOrderAccess } from './middleware/auth';

const app = express();
const PORT = process.env.PORT || 3002;

// Initialize tracing
initTracer('service-orders');

// Database connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// Middleware
app.use(express.json());
app.use((req, res, next) => {
  const requestId = req.headers['x-request-id'] as string;
  (req as any).requestId = requestId;
  logRequest(req);
  next();
});

// Routes
app.post('/v1/orders', authenticateToken, async (req: any, res) => {
  try {
    const { items, total_amount } = req.body;
    const userId = req.user.userId;

    // Validation
    if (!items || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Items array is required and cannot be empty'
        }
      });
    }

    if (!total_amount || total_amount <= 0) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Valid total amount is required'
        }
      });
    }

    // Create order
    const result = await pool.query(
      `INSERT INTO orders (user_id, items, total_amount, status) 
       VALUES ($1, $2, $3, 'created') 
       RETURNING *`,
      [userId, JSON.stringify(items), total_amount]
    );

    const order = result.rows[0];

    // Publish domain event (placeholder for message broker)
    logger.info('Order created', { 
      orderId: order.id, 
      userId: order.user_id,
      event: 'ORDER_CREATED'
    });

    res.status(201).json({
      success: true,
      data: order
    });

  } catch (error) {
    logger.error('Create order error:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

app.get('/v1/orders/:id', authenticateToken, authorizeOrderAccess, async (req: any, res) => {
  try {
    const { id } = req.params;

    const result = await pool.query(
      'SELECT * FROM orders WHERE id = $1',
      [id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'ORDER_NOT_FOUND',
          message: 'Order not found'
        }
      });
    }

    res.json({
      success: true,
      data: result.rows[0]
    });

  } catch (error) {
    logger.error('Get order error:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

app.get('/v1/orders', authenticateToken, async (req: any, res) => {
  try {
    const userId = req.user.userId;
    const { page = 1, limit = 10, status, sort = 'created_at' } = req.query;
    const offset = (page - 1) * limit;

    let query = `SELECT * FROM orders WHERE user_id = $1`;
    let params: any[] = [userId];
    let paramCount = 1;

    if (status) {
      paramCount++;
      query += ` AND status = $${paramCount}`;
      params.push(status);
    }

    query += ` ORDER BY $${paramCount + 1} DESC LIMIT $${paramCount + 2} OFFSET $${paramCount + 3}`;
    params.push(sort, limit, offset);

    const result = await pool.query(query, params);

    // Get total count
    let countQuery = `SELECT COUNT(*) FROM orders WHERE user_id = $1`;
    let countParams: any[] = [userId];
    
    if (status) {
      countQuery += ` AND status = $2`;
      countParams.push(status);
    }

    const countResult = await pool.query(countQuery, countParams);

    res.json({
      success: true,
      data: {
        orders: result.rows,
        pagination: {
          page: parseInt(page),
          limit: parseInt(limit),
          total: parseInt(countResult.rows[0].count),
          pages: Math.ceil(parseInt(countResult.rows[0].count) / limit)
        }
      }
    });

  } catch (error) {
    logger.error('Get orders error:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

app.patch('/v1/orders/:id/status', authenticateToken, authorizeOrderAccess, async (req: any, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    const validStatuses = ['created', 'in_progress', 'completed', 'cancelled'];
    if (!status || !validStatuses.includes(status)) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: `Status must be one of: ${validStatuses.join(', ')}`
        }
      });
    }

    const result = await pool.query(
      'UPDATE orders SET status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *',
      [status, id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'ORDER_NOT_FOUND',
          message: 'Order not found'
        }
      });
    }

    // Publish domain event
    logger.info('Order status updated', { 
      orderId: id, 
      newStatus: status,
      event: 'ORDER_STATUS_UPDATED'
    });

    res.json({
      success: true,
      data: result.rows[0]
    });

  } catch (error) {
    logger.error('Update order status error:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

app.delete('/v1/orders/:id', authenticateToken, authorizeOrderAccess, async (req: any, res) => {
  try {
    const { id } = req.params;

    const result = await pool.query(
      'UPDATE orders SET status = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *',
      ['cancelled', id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'ORDER_NOT_FOUND',
          message: 'Order not found'
        }
      });
    }

    res.json({
      success: true,
      data: { message: 'Order cancelled successfully' }
    });

  } catch (error) {
    logger.error('Cancel order error:', error);
    res.status(500).json({
      success: false,
      error: {
        code: 'INTERNAL_ERROR',
        message: 'Internal server error'
      }
    });
  }
});

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    success: true, 
    data: { 
      status: 'OK', 
      service: 'service-orders',
      timestamp: new Date().toISOString()
    } 
  });
});

app.listen(PORT, () => {
  logger.info(`Orders service running on port ${PORT}`);
});