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
const TARGET_TAG = process.env.TARGET_TAG || 'ev_new_message';
const PROCESSED_TAG = 'ev_processed'; // Tag to mark tickets as processed

// The new EV4 Account Approval process Macro ID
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

const missingVars = Object.entries(requiredEnvVars).filter(([, v]) => !v).map(([k]) => k);
if (missingVars.length > 0) {
  console.error('❌ FATAL: Missing required environment variables!');
  missingVars.forEach(v => console.error(`   - ${v}: [MISSING]`));
  process.exit(1);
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

  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    console.warn('Webhook rejected: invalid signature');
    return res.status(401).json({ error: 'Unauthorized' });
  }

  next();
}

// Admin endpoint auth middleware
function verifyAdminSecret(req, res, next) {
  const provided = req.headers['x-admin-secret'];
  if (!provided || !crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(ADMIN_SECRET))) {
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
const TOKEN_REFRESH_BUFFER_MS = 60000; // refresh 60s before actual expiry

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

// Axios Interceptor for 401 retry handling
axios.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config;
    const isUnauthorized = error.response && error.response.status === 401;
    const isTokenEndpoint = config && config.url && config.url.includes('/oauth/tokens');

    if (isUnauthorized && !isTokenEndpoint && config && !config._retriedOAuth) {
      config._retriedOAuth = true;
      invalidateAccessToken();
      config.headers['Authorization'] = `Bearer ${await getAccessToken()}`;
      return axios(config);
    }
    return Promise.reject(error);
  }
);

// Extract contact information from ticket content
function extractContactInfo(ticketContent) {
  const \$ = cheerio.load(ticketContent);
  const contactInfo = {
    firstName: '',
    lastName: '',
    email: '',
    phone: ''
  };

  try {
    console.log('Raw ticket content preview:', ticketContent.substring(0, 500));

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
    const phoneMatch = ticketContent.match(/Phone[:\s]+([\d\-\+\(\s]+)/i);

    if (firstNameMatch) contactInfo.firstName = firstNameMatch[1];
    if (lastNameMatch) contactInfo.lastName = lastNameMatch[1];
    if (emailMatch) contactInfo.email = emailMatch[1];
    if (phoneMatch) contactInfo.phone = phoneMatch[1].trim();

    if (!contactInfo.email) {
      const emailPattern = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
      const emails = ticketContent.match(emailPattern);
      if (emails && emails.length > 0) {
        const userEmail = emails.find(email => {
          return !email.includes('elotouch.com') && 
                 !email.includes('zendesk.com') &&
                 !email.includes('noreply');
        });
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
    if (/^(\d)\1+$/.test(subscriberPart)) return true;
    return false;
  }
  
  if (digitsOnly.length === 11 && digitsOnly.startsWith('1')) {
    const areaCode = digitsOnly.slice(1, 4);
    const withoutCountryCode = digitsOnly.slice(1);
    if (invalidAreaCodes.includes(areaCode) || isFakeNumber(withoutCountryCode)) {
      return null;
    }
    return `+${digitsOnly}`;
  }
  
  if (digitsOnly.length === 10) {
    const areaCode = digitsOnly.slice(0, 3);
    if (isFakeNumber(digitsOnly)) {
      return null;
    }
    if (areaCode >= '200' && areaCode <= '999' && 
        !areaCode.startsWith('0') && 
        !areaCode.startsWith('1') &&
        !invalidAreaCodes.includes(areaCode)) {
      return `+1${digitsOnly}`;
    }
    return null;
  }
  return null;
}

// Create new user in Zendesk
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
      }
    }
    const response = await axios.post(
      `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
      userData,
      { headers: await getZendeskHeaders() }
    );
    return response.data.user;
  } catch (error) {
    if (error.response?.status === 422 && error.response?.data?.details?.phone) {
      delete userData.user.phone;
      const retryResponse = await axios.post(
        `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
        userData,
        { headers: await getZendeskHeaders() }
      );
      return retryResponse.data.user;
    }
    throw error;
  }
}

// Update ticket with requester and group assignment
async function updateTicketRequestor(ticketId, userId) {
  try {
    const updateData = {
      ticket: {
        requester_id: userId,
        assignee_id: null,
        group_id: parseInt(TARGET_GROUP_ID),
        additional_tags: [PROCESSED_TAG],
        comment: {
          body: 'Contact information processed and user assigned automatically for new approval process.',
          public: false
        }
      }
    };
    const response = await axios.put(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json`,
      updateData,
      { headers: await getZendeskHeaders() }
    );
    return response.data.ticket;
  } catch (error) {
    console.error('Error updating ticket requester:', error.response?.status);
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

// Apply macro actions directly using Zendesk's official pre-calculated API engine
async function applyMacro(ticketId, macroId) {
  try {
    console.log(`Applying macro ${macroId} to ticket ${ticketId}...`);
    
    // Ask Zendesk to calculate exact ticket changes for this macro
    const previewResponse = await axios.get(
      `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}/macros/${macroId}/apply.json`,
      { headers: await getZendeskHeaders() }
    );
    
    const macroTicketChanges = previewResponse.data.result.ticket;
    
    if (!macroTicketChanges || Object.keys(macroTicketChanges).length === 0) {
      console.log(`⚠️ Zendesk returned no applicable changes for macro ${macroId}`);
      return null;
    }
    
    console.log('Zendesk calculated macro update payload:', JSON.stringify(macroTicketChanges, null, 2));
    
    // Directly apply Zendesk-calculated updates to the ticket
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
    throw error;
  }
}

// Main processing function - ADAPTED FOR THE NEW EV4 APPROVAL PROCESS
async function processTicket(ticketId) {
  try {
    console.log(`Processing ticket ${ticketId}`);
    if (recentlyProcessed.has(ticketId)) {
      return { success: false, reason: 'Recently processed (cooldown)' };
    }
    
    const ticket = await getTicketDetails(ticketId);
    
    if (!ticket.tags.includes(TARGET_TAG)) {
      return { success: false, reason: 'Missing target tag' };
    }
    if (ticket.tags.includes(PROCESSED_TAG)) {
      return { success: false, reason: 'Already processed' };
    }
    
    recentlyProcessed.set(ticketId, Date.now());
    let ticketContent = ticket.description || '';
    
    if (ticket.comments && ticket.comments.length > 0) {
      ticketContent += ' ' + ticket.comments.map(comment => comment.html_body || comment.body).join(' ');
    }
    const contactInfo = extractContactInfo(ticketContent);
    
    if (!contactInfo.email || (!contactInfo.firstName && !contactInfo.lastName)) {
      return { success: false, reason: 'Incomplete contact details' };
    }
    
    const user = await createUser(contactInfo);
    console.log(`Created/updated user: ${user.id} (${user.email})`);
    
    // STEP 1: Update ticket with user as requester FIRST
    console.log('Step 1: Setting ticket requester to ensure macro targets the new customer...');
    await updateTicketRequestor(ticketId, user.id);
    
    // STEP 2: Apply the new macro (macro handles staging updates/internal emails)
    try {
      const macro = await verifyMacro(MACRO_ID);
      if (macro) {
        console.log(`Step 2: Applying newly referenced approval process macro (${MACRO_ID}) with correct requester details...`);
        await applyMacro(ticketId, MACRO_ID);
      } else {
        console.log(`Warning: Macro ${MACRO_ID} not found`);
      }
    } catch (macroError) {
      console.log(`Warning: Could not apply macro ${MACRO_ID}:`, macroError.message);
    }
    
    // STEP 3: Auto-close is removed!
    con
