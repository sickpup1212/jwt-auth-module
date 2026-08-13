/**
 * Express application setup.
 */

const express = require('express');
const authRoutes = require('./routes/auth');

const app = express();

// Parse JSON bodies
app.use(express.json());

// Mount auth routes
app.use('/api/auth', authRoutes);

// Health check
app.get('/health', (req, res) => res.json({ status: 'ok' }));

module.exports = app;
