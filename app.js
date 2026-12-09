const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const crypto = require('crypto');
const app = express();

// Configuration - USE ENVIRONMENT VARIABLES
const ZENDESK_SUBDOMAIN = process.env.ZENDESK_SUBDOMAIN || 'elotouchcare';
const ZENDESK_DOMAIN = process.env.ZENDESK_DOMAIN || `https://${ZENDESK_SUBDOMAIN}.zendesk.com`;
const OAUTH_CLIENT_ID = process.env.ZENDESK_OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.ZENDESK_OAUTH_CLIENT_SECRET;
const WEBHOOK_SECRET = process.env.ZENDESKEVM_WEBHOOK_SECRET;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TARGET_TAG = process.env.TARGET_TAG || 'need_auth';
const PENDING_AUTH_TAG = 'pending_auth';
const PROCESSED_TAG = 'ev_processed'; // Tag to mark tickets as processed
const MACRO_ID = process.env.MACRO_ID || '45641587141911';
const TARGET_GROUP_ID = process.env.TARGET_GROUP_ID || '31112854673047'; // TS - NA/LATAM group ID

// In-memory cache to prevent duplicate processing within short time windows
const recentlyProcessed = new Map();
const PROCESSING_COOLDOWN_MS = 60000; // 1 minute cooldown

// Clean up old entries every 5 minutes
setInterval(() => {
  const now = Date.now();
  for (const [ticketId, timestamp] of recentlyProcessed.entries()) {
    if (now - timestamp > PROCESSING_COOLDOWN_MS) {
      recentlyProcessed.delete(ticketId);
    }
  }
}, 300000);

// Validate required environment variables on startup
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
  missingVars.forEach(name => console.error(`   - ${name}: [MISSING]`));
  process.exit(1);
}

function safeEqual(expected, provided) {
  if (typeof expected !== 'string' || typeof provided !== 'string') {
    return false;
  }

  const expectedBuffer = Buffer.from(expected);
  const providedBuffer = Buffer.from(provided);

  return expectedBuffer.length === providedBuffer.length &&
    crypto.timingSafeEqual(expectedBuffer, providedBuffer);
}

// Webhook signature verification middleware
function verifyZendeskSignature(req, res, next) {
  const signature = req.headers['x-zendesk-webhook-signature'];
  const timestamp = req.headers['x-zendesk-webhook-signature-timestamp'];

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

// Admin endpoint auth middleware
function verifyAdminSecret(req, res, next) {
  const provided = req.headers['x-admin-secret'];

  if (!safeEqual(ADMIN_SECRET, provided)) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  next();
}

// Middleware - capture raw body for signature verification
app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));

// OAuth token cache
let cachedToken = null;
let tokenExpiresAt = 0;
const TOKEN_REFRESH_BUFFER_MS = 60000;

async function getAccessToken() {
  if (cachedToken && Date.now() < tokenExpiresAt) {
    return cachedToken;
  }

  const response = await axios.post(`${ZENDESK_DOMAIN}/oauth/tokens`, {
    grant_type: 'client_credentials',
    client_id: OAUTH_CLIENT_ID,
    client_secret: OAUTH_CLIENT_SECRET,
    scope: 'tickets:read tickets:write users:read users:write macros:read'
  });

  if (!response.data?.access_token || !response.data?.expires_in) {
    throw new Error('Zendesk OAuth response did not contain a valid access token');
  }

  cachedToken = response.data.access_token;
  tokenExpiresAt = Date.now() + (response.data.expires_in * 1000) - TOKEN_REFRESH_BUFFER_MS;
  return cachedToken;
}

function invalidateAccessToken() {
  cachedToken = null;
  tokenExpiresAt = 0;
}

// Helper function to create authenticated Zendesk API headers
async function getZendeskHeaders() {
  const token = await getAccessToken();

  return {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${token}`
  };
}

// Retry once with a fresh OAuth token if Zendesk returns 401
axios.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config;
    const isUnauthorized = error.response?.status === 401;
    const isTokenEndpoint = config?.url?.includes('/oauth/tokens');

    if (isUnauthorized && !isTokenEndpoint && config && !config._retriedOAuth) {
      config._retriedOAuth = true;
      invalidateAccessToken();
      config.headers = config.headers || {};
      config.headers.Authorization = `Bearer ${await getAccessToken()}`;
      return axios(config);
    }

    return Promise.reject(error);
  }
);

// Extract contact information from ticket content
function extractContactInfo(ticketContent) {
  const $ = cheerio.load(ticketContent || '');
  const contactInfo = {
    firstName: '',
    lastName: '',
    email: '',
    phone: ''
  };

  try {
    console.log('Raw ticket content preview:', (ticketContent || '').substring(0, 500));

    $('table tr').each((index, element) => {
      const cells = $(element).find('td');
      if (cells.length >= 2) {
        const label = $(cells[0]).text().trim();
        const value = $(cells[1]).text().trim();

        console.log(`Found table row: "${label}" = "${value}"`);

        switch (label) {
          case 'First Name':
            contactInfo.firstName = value;
            break;
          case 'Last Name':
            contactInfo.lastName = value;
            break;
          case 'Company Email':
          case 'Email':
            contactInfo.email = value;
            break;
          case 'Phone':
            contactInfo.phone = value;
            break;
        }
      }
    });

    const firstNameMatch = ticketContent.match(/First\s+Name[:\s]+([^\s\n<]+)/i);
    const lastNameMatch = ticketContent.match(/Last\s+Name[:\s]+([^\s\n<]+)/i);
    const emailMatch = ticketContent.match(/(?:Company\s+Email|Email)[:\s]+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
    const phoneMatch = ticketContent.match(/Phone[:\s]+([\d\-\+\(\)\s]+)/i);

    if (!contactInfo.firstName && firstNameMatch) contactInfo.firstName = firstNameMatch[1];
    if (!contactInfo.lastName && lastNameMatch) contactInfo.lastName = lastNameMatch[1];
    if (!contactInfo.email && emailMatch) contactInfo.email = emailMatch[1];
    if (!contactInfo.phone && phoneMatch) contactInfo.phone = phoneMatch[1].trim();

    if (!contactInfo.email) {
      const emailPattern = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
      const emails = ticketContent.match(emailPattern);

      if (emails && emails.length > 0) {
        const userEmail = emails.find(email =>
          !email.toLowerCase().includes('elotouch.com') &&
          !email.toLowerCase().includes('zendesk.com') &&
          !email.toLowerCase().includes('noreply')
        );

        if (userEmail) {
          contactInfo.email = userEmail;
        }
      }
    }

    $('[style*="background"], .highlight').each((index, element) => {
      const text = $(element).text().trim();
      console.log(`Found highlighted text: "${text}"`);

      if (text.includes('@') && !contactInfo.email) {
        contactInfo.email = text;
      }
    });

    contactInfo.firstName = contactInfo.firstName.trim();
    contactInfo.lastName = contactInfo.lastName.trim();
    contactInfo.email = contactInfo.email.trim();
    contactInfo.phone = contactInfo.phone.trim();

    console.log('Extracted contact info:', contactInfo);
  } catch (error) {
    console.error('Error extracting contact info:', error);
  }

  return contactInfo;
}

// Check if user exists in Zendesk
async function findUserByEmail(email) {
  try {
    const response = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/users/search.json?query=email:${encodeURIComponent(email)}`,
      { headers: await getZendeskHeaders() }
    );

    return response.data.users.length > 0 ? response.data.users[0] : null;
  } catch (error) {
    console.error('Error searching for user:', error.response?.data || error.message);
    return null;
  }
}

// Format phone number to E.164 format: +1XXXXXXXXXX
function formatPhoneNumber(phone) {
  if (!phone) return null;

  const digitsOnly = phone.replace(/\D/g, '');
  const invalidAreaCodes = ['211', '311', '411', '511', '611', '711', '811', '911'];

  function isFakeNumber(digits) {
    if (/^(\d)\1+$/.test(digits)) return true;

    const testPatterns = [
      '1234567890', '0987654321', '1111111111', '0000000000',
      '1231231234', '5555555555', '9999999999'
    ];

    if (testPatterns.includes(digits)) return true;

    const subscriberPart = digits.slice(-7);
    return /^(\d)\1+$/.test(subscriberPart);
  }

  if (digitsOnly.length === 11 && digitsOnly.startsWith('1')) {
    const areaCode = digitsOnly.slice(1, 4);
    const withoutCountryCode = digitsOnly.slice(1);

    if (invalidAreaCodes.includes(areaCode)) {
      console.log(`Phone number "${phone}" has invalid area code ${areaCode}, skipping phone field`);
      return null;
    }

    if (isFakeNumber(withoutCountryCode)) {
      console.log(`Phone number "${phone}" appears fake/test, skipping phone field`);
      return null;
    }

    return `+${digitsOnly}`;
  }

  if (digitsOnly.length === 10) {
    const areaCode = digitsOnly.slice(0, 3);

    if (isFakeNumber(digitsOnly)) {
      console.log(`Phone number "${phone}" appears fake/test, skipping phone field`);
      return null;
    }

    if (
      areaCode >= '200' && areaCode <= '999' &&
      !areaCode.startsWith('0') &&
      !areaCode.startsWith('1') &&
      !invalidAreaCodes.includes(areaCode)
    ) {
      return `+1${digitsOnly}`;
    }

    console.log(`Phone number "${phone}" has invalid area code ${areaCode}, skipping phone field`);
  } else {
    console.log(`Phone number "${phone}" doesn't match US format, skipping phone field`);
  }

  return null;
}

// Create or update user in Zendesk
async function createUser(contactInfo) {
  const userData = {
    user: {
      name: `${contactInfo.firstName} ${contactInfo.lastName}`.trim(),
      email: contactInfo.email,
      role: 'end-user',
      verified: true
    }
  };

  try {
    if (contactInfo.phone) {
      const formattedPhone = formatPhoneNumber(contactInfo.phone);
      if (formattedPhone) {
        userData.user.phone = formattedPhone;
        console.log(`Formatted phone: "${contactInfo.phone}" → "${formattedPhone}"`);
      }
    }

    console.log('Attempting to create/update user with data:', JSON.stringify(userData, null, 2));

    const response = await axios.post(
      `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
      userData,
      { headers: await getZendeskHeaders() }
    );

    console.log('Created/updated user:', response.data.user.id);
    return response.data.user;
  } catch (error) {
    console.error('Error creating user - Status:', error.response?.status);
    console.error('Error creating user - Data:', JSON.stringify(error.response?.data, null, 2));

    if (error.response?.status === 422 && error.response?.data?.details?.phone) {
      console.log('Phone validation failed, retrying without phone number...');
      delete userData.user.phone;

      try {
        const retryResponse = await axios.post(
          `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
          userData,
          { headers: await getZendeskHeaders() }
        );

        console.log('Created/updated user (without phone):', retryResponse.data.user.id);
        return retryResponse.data.user;
      } catch (retryError) {
        console.error('Retry without phone also failed:', retryError.message);
        throw retryError;
      }
    }

    throw error;
  }
}

// Update ticket with requester and group assignment
async function updateTicketRequester(ticketId, userId) {
  try {
    const updateData = {
      ticket: {
        requester_id: userId,
        assignee_id: null,
        group_id: parseInt(TARGET_GROUP_ID, 10),
        additional_tags: [PROCESSED_TAG],
        comment: {
          body: 'Contact information processed and user assigned automatically for new approval process.',
          public: false
        }
      }
    };

    console.log('Attempting to update ticket requester with data:', JSON.stringify(updateData, null, 2));

    const response = await axios.put(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json`,
      updateData,
      { headers: await getZendeskHeaders() }
    );

    console.log(`Updated ticket ${ticketId} with requester ${userId} and assigned to group`);
    return response.data.ticket;
  } catch (error) {
    console.error('Error updating ticket requester:', error.response?.status, error.response?.data);
    throw error;
  }
}

// Verify macro exists and is active
async function verifyMacro(macroId) {
  try {
    const response = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/macros/${macroId}.json`,
      { headers: await getZendeskHeaders() }
    );

    return response.data.macro;
  } catch (error) {
    console.error('Error verifying macro:', error.response?.data || error.message);
    return null;
  }
}

// Apply a macro using Zendesk's official pre-calculated macro API
async function applyMacro(ticketId, macroId) {
  try {
    console.log(`Applying macro ${macroId} to ticket ${ticketId}...`);

    const previewResponse = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}/macros/${macroId}/apply.json`,
      { headers: await getZendeskHeaders() }
    );

    const macroTicketChanges = previewResponse.data?.result?.ticket;

    if (!macroTicketChanges || Object.keys(macroTicketChanges).length === 0) {
      console.log(`⚠️ Zendesk returned no applicable changes for macro ${macroId}`);
      return null;
    }

    console.log('Zendesk calculated macro update payload:', JSON.stringify(macroTicketChanges, null, 2));

    const response = await axios.put(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json`,
      { ticket: macroTicketChanges },
      { headers: await getZendeskHeaders() }
    );

    console.log(`✅ Successfully applied macro ${macroId} actions to ticket ${ticketId}`);
    return response.data;
  } catch (error) {
    console.error('❌ Failed to apply macro through Zendesk API:', error.response?.data || error.message);
    throw error;
  }
}

// Get ticket details
async function getTicketDetails(ticketId) {
  try {
    const response = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json?include=comments`,
      { headers: await getZendeskHeaders() }
    );

    return response.data.ticket;
  } catch (error) {
    console.error('Error getting ticket details:', error.response?.data || error.message);
    throw error;
  }
}

// Main EV4 processing function
async function processTicket(ticketId) {
  try {
    console.log(`Processing ticket ${ticketId}`);

    if (recentlyProcessed.has(ticketId)) {
      console.log(`Ticket ${ticketId} was recently processed, skipping (in-memory cache)`);
      return { success: false, reason: 'Recently processed (cooldown)' };
    }

    const ticket = await getTicketDetails(ticketId);
    const tags = Array.isArray(ticket.tags) ? ticket.tags : [];
    const normalizedTags = new Set(
      tags.map(tag => String(tag).trim().toLowerCase().replace(/\s+/g, '_'))
    );

    if (normalizedTags.has(PENDING_AUTH_TAG)) {
      console.log(`Ticket ${ticketId} has ${PENDING_AUTH_TAG}, skipping`);
      return { success: false, reason: 'Pending authorization' };
    }

    if (!normalizedTags.has(TARGET_TAG)) {
      console.log(`Ticket ${ticketId} doesn't have ${TARGET_TAG}, skipping`);
      return { success: false, reason: 'Missing required tag' };
    }

    if (normalizedTags.has(PROCESSED_TAG)) {
      console.log(`Ticket ${ticketId} already has ${PROCESSED_TAG}, skipping`);
      return { success: false, reason: 'Already processed' };
    }

    recentlyProcessed.set(ticketId, Date.now());

    let ticketContent = ticket.description || '';

    if (Array.isArray(ticket.comments) && ticket.comments.length > 0) {
      ticketContent += ' ' + ticket.comments
        .map(comment => comment.html_body || comment.body || '')
        .join(' ');
    }

    const contactInfo = extractContactInfo(ticketContent);

    if (!contactInfo.email) {
      recentlyProcessed.delete(ticketId);
      return { success: false, reason: 'No email found' };
    }

    if (!contactInfo.firstName && !contactInfo.lastName) {
      recentlyProcessed.delete(ticketId);
      return { success: false, reason: 'No name found' };
    }

    const user = await createUser(contactInfo);
    console.log(`Created/updated user: ${user.id} (${user.email})`);

    // Step 1: Set requester and group before applying the macro
    console.log('Step 1: Setting ticket requester to ensure macro targets the new customer...');
    await updateTicketRequester(ticketId, user.id);

    // Step 2: Apply the EV4 macro; no forced auto-close step
    try {
      const macro = await verifyMacro(MACRO_ID);

      if (macro) {
        console.log(`Step 2: Applying EV4 approval macro (${MACRO_ID})...`);
        await applyMacro(ticketId, MACRO_ID);
      } else {
        console.log(`Warning: Macro ${MACRO_ID} not found`);
      }
    } catch (macroError) {
      console.log(`Warning: Could not apply macro ${MACRO_ID}:`, macroError.message);
    }

    return {
      success: true,
      userId: user.id,
      userEmail: user.email,
      contactInfo
    };
  } catch (error) {
    recentlyProcessed.delete(ticketId);
    console.error(`Error processing ticket ${ticketId}:`, error.message, error.response?.data);
    return { success: false, reason: error.message };
  }
}

// Webhook endpoint for Zendesk
app.post('/webhook/zendesk', verifyZendeskSignature, async (req, res) => {
  try {
    console.log('Received webhook:', JSON.stringify(req.body, null, 2));

    const rawId = req.body?.ticket?.id;
    const ticketId = parseInt(rawId, 10);

    if (!rawId || isNaN(ticketId) || ticketId <= 0) {
      return res.status(400).json({ error: 'Invalid or missing ticket ID' });
    }

    const result = await processTicket(ticketId);

    return res.json({
      success: result.success,
      ticketId,
      result
    });
  } catch (error) {
    console.error('Webhook error:', error);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// Manual processing endpoint (admin only)
app.post('/process-ticket/:ticketId', verifyAdminSecret, async (req, res) => {
  try {
    const ticketId = parseInt(req.params.ticketId, 10);

    if (isNaN(ticketId) || ticketId <= 0) {
      return res.status(400).json({ error: 'Invalid ticket ID' });
    }

    const result = await processTicket(ticketId);

    return res.json({
      success: result.success,
      ticketId,
      result
    });
  } catch (error) {
    console.error('Manual processing error:', error);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// Test macro endpoint (admin only)
app.get('/test-macro/:macroId', verifyAdminSecret, async (req, res) => {
  try {
    const macroId = parseInt(req.params.macroId, 10);

    if (isNaN(macroId) || macroId <= 0) {
      return res.status(400).json({ error: 'Invalid macro ID' });
    }

    const response = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/macros/${macroId}.json`,
      { headers: await getZendeskHeaders() }
    );

    const macro = response.data.macro;

    return res.json({
      success: true,
      macro: {
        id: macro.id,
        title: macro.title,
        active: macro.active,
        actions: macro.actions,
        description: macro.description
      }
    });
  } catch (error) {
    console.error('Test macro error:', error);
    return res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// Test auth endpoint (admin only)
app.get('/test-auth', verifyAdminSecret, async (req, res) => {
  try {
    const response = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/users/me.json`,
      { headers: await getZendeskHeaders() }
    );

    return res.json({
      success: true,
      authenticated_as: response.data.user.email,
      user_id: response.data.user.id,
      role: response.data.user.role
    });
  } catch (error) {
    console.error('Test auth error:', error);
    return res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

// Health check endpoint
app.get('/health', (req, res) => {
  return res.json({
    status: 'healthy',
    timestamp: new Date().toISOString()
  });
});

// Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Zendesk Contact Creator running on port ${PORT}`);
  console.log(`Webhook endpoint: http://localhost:${PORT}/webhook/zendesk`);
  console.log(`Manual processing: http://localhost:${PORT}/process-ticket/{ticketId}`);
  console.log(`Test auth: http://localhost:${PORT}/test-auth`);
  console.log(`Health check: http://localhost:${PORT}/health`);
});

module.exports = app;
