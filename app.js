const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const crypto = require('crypto');

const app = express();

// Configuration
const ZENDESK_SUBDOMAIN =
  process.env.ZENDESK_SUBDOMAIN || 'elotouchcare';
const ZENDESK_DOMAIN =
  process.env.ZENDESK_DOMAIN ||
  `https://${ZENDESK_SUBDOMAIN}.zendesk.com`;

const OAUTH_CLIENT_ID = process.env.ZENDESK_OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.ZENDESK_OAUTH_CLIENT_SECRET;
const WEBHOOK_SECRET = process.env.ZENDESKEVM_WEBHOOK_SECRET;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TARGET_TAG = process.env.TARGET_TAG || 'ev_new_message';
const PROCESSED_TAG = 'ev_processed';
const MACRO_ID =
  process.env.MACRO_ID || '45641587141911';
const TARGET_GROUP_ID =
  process.env.TARGET_GROUP_ID || '31112854673047';

const PORT = Number.parseInt(process.env.PORT || '3000', 10);

const recentlyProcessed = new Map();
const PROCESSING_COOLDOWN_MS = 60 * 1000;

setInterval(() => {
  const now = Date.now();

  for (const [ticketId, timestamp] of recentlyProcessed.entries()) {
    if (now - timestamp > PROCESSING_COOLDOWN_MS) {
      recentlyProcessed.delete(ticketId);
    }
  }
}, 5 * 60 * 1000);

// Validate required environment variables
const requiredEnvVars = {
  ZENDESK_OAUTH_CLIENT_ID: OAUTH_CLIENT_ID,
  ZENDESK_OAUTH_CLIENT_SECRET: OAUTH_CLIENT_SECRET,
  ZENDESKEVM_WEBHOOK_SECRET: WEBHOOK_SECRET,
  ADMIN_SECRET: ADMIN_SECRET
};

const missingVars = Object.entries(requiredEnvVars)
  .filter(([, value]) => !value)
  .map(([name]) => name);

if (missingVars.length > 0) {
  console.error('❌ FATAL: Missing required environment variables!');
  missingVars.forEach(name =>
    console.error(`   - ${name}: [MISSING]`)
  );
  process.exit(1);
}

if (!/^\d+$/.test(MACRO_ID)) {
  console.error(`❌ FATAL: Invalid MACRO_ID: ${MACRO_ID}`);
  process.exit(1);
}

if (!/^\d+$/.test(TARGET_GROUP_ID)) {
  console.error(`❌ FATAL: Invalid TARGET_GROUP_ID: ${TARGET_GROUP_ID}`);
  process.exit(1);
}

function safeEqual(expected, provided) {
  if (
    typeof expected !== 'string' ||
    typeof provided !== 'string'
  ) {
    return false;
  }

  const expectedBuffer = Buffer.from(expected);
  const providedBuffer = Buffer.from(provided);

  return (
    expectedBuffer.length === providedBuffer.length &&
    crypto.timingSafeEqual(expectedBuffer, providedBuffer)
  );
}

// Capture raw body for webhook signature verification
app.use(
  express.json({
    verify: (req, res, body) => {
      req.rawBody = body.toString('utf8');
    }
  })
);

// Webhook signature verification middleware
function verifyZendeskSignature(req, res, next) {
  const signature =
    req.headers['x-zendesk-webhook-signature'];
  const timestamp =
    req.headers['x-zendesk-webhook-signature-timestamp'];

  if (!signature || !timestamp) {
    console.warn('Webhook rejected: missing signature headers');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const payload = timestamp + req.rawBody;
  const expected = crypto
    .createHmac('sha256', WEBHOOK_SECRET)
    .update(payload)
    .digest('base64');

  if (!safeEqual(expected, signature)) {
    console.warn('Webhook rejected: invalid signature');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  next();
}

// Admin endpoint authentication middleware
function verifyAdminSecret(req, res, next) {
  const provided = req.headers['x-admin-secret'];

  if (!safeEqual(ADMIN_SECRET, provided)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  next();
}

// OAuth token cache
let cachedToken = null;
let tokenExpiresAt = 0;
const TOKEN_REFRESH_BUFFER_MS = 60 * 1000;

async function getAccessToken() {
  if (cachedToken && Date*

