const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const crypto = require('crypto');

const app = express();

const ZENDESK_SUBDOMAIN = process.env.ZENDESK_SUBDOMAIN || 'elotouchcare';
const ZENDESK_DOMAIN = process.env.ZENDESK_DOMAIN || `https://${ZENDESK_SUBDOMAIN}.zendesk.com`;
const OAUTH_CLIENT_ID = process.env.ZENDESK_OAUTH_CLIENT_ID;
const OAUTH_CLIENT_SECRET = process.env.ZENDESK_OAUTH_CLIENT_SECRET;
const WEBHOOK_SECRET = process.env.ZENDESKEVM_WEBHOOK_SECRET;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TARGET_TAG = 'need_auth';
const PENDING_AUTH_TAG = 'pending_auth';
const PROCESSED_TAG = 'ev_processed';
const STARTING_MACRO_NOTE = 'Starting Macro: EV4 Authorization';
// Matches "Authorization" and the "Authorzation" typo used in the Zendesk trigger note.
const STARTING_MACRO_NOTE_PATTERN = /starting macro:\s*ev4 authori?zation/;
const MACRO_ID = process.env.MACRO_ID || '45641587141911';
const TARGET_GROUP_ID = process.env.TARGET_GROUP_ID || '31112854673047';
const ASSIGNEE_ID = Number.parseInt(process.env.ASSIGNEE_ID || '38125927825687', 10); // "Zendesk Agent"
const PORT = Number.parseInt(process.env.PORT || '3000', 10);

const requiredEnvVars = {
  ZENDESK_OAUTH_CLIENT_ID: OAUTH_CLIENT_ID,
  ZENDESK_OAUTH_CLIENT_SECRET: OAUTH_CLIENT_SECRET,
  ZENDESKEVM_WEBHOOK_SECRET: WEBHOOK_SECRET,
  ADMIN_SECRET
};
const missingVars = Object.entries(requiredEnvVars)
  .filter(([, value]) => !value)
  .map(([name]) => name);

if (missingVars.length) {
  console.error('FATAL: Missing required environment variables:', missingVars.join(', '));
  process.exit(1);
}

const recentlyProcessed = new Map();
const PROCESSING_COOLDOWN_MS = 60_000;
setInterval(() => {
  const now = Date.now();
  for (const [ticketId, timestamp] of recentlyProcessed) {
    if (now - timestamp > PROCESSING_COOLDOWN_MS) recentlyProcessed.delete(ticketId);
  }
}, 300_000);

function safeEqual(expected, provided) {
  if (typeof expected !== 'string' || typeof provided !== 'string') return false;
  const expectedBuffer = Buffer.from(expected);
  const providedBuffer = Buffer.from(provided);
  return expectedBuffer.length === providedBuffer.length &&
    crypto.timingSafeEqual(expectedBuffer, providedBuffer);
}

app.use(express.json({
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));

function verifyZendeskSignature(req, res, next) {
  const signature = req.headers['x-zendesk-webhook-signature'];
  const timestamp = req.headers['x-zendesk-webhook-signature-timestamp'];
  if (!signature || !timestamp || typeof req.rawBody !== 'string') {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  const expected = crypto.createHmac('sha256', WEBHOOK_SECRET)
    .update(timestamp + req.rawBody)
    .digest('base64');
  if (!safeEqual(expected, signature)) {
    console.warn('Webhook rejected: invalid signature');
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

function verifyAdminSecret(req, res, next) {
  if (!safeEqual(ADMIN_SECRET, req.headers['x-admin-secret'])) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  next();
}

let cachedToken = null;
let tokenExpiresAt = 0;
const TOKEN_REFRESH_BUFFER_MS = 60_000;

async function getAccessToken() {
  if (cachedToken && Date.now() < tokenExpiresAt) return cachedToken;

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
  tokenExpiresAt = Date.now() + response.data.expires_in * 1000 - TOKEN_REFRESH_BUFFER_MS;
  return cachedToken;
}

function invalidateAccessToken() {
  cachedToken = null;
  tokenExpiresAt = 0;
}

async function getZendeskHeaders() {
  return {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${await getAccessToken()}`
  };
}

axios.interceptors.response.use(
  response => response,
  async error => {
    const config = error.config;
    if (
      error.response?.status === 401 &&
      config &&
      !config.url?.includes('/oauth/tokens') &&
      !config._retriedOAuth
    ) {
      config._retriedOAuth = true;
      invalidateAccessToken();
      config.headers = config.headers || {};
      config.headers.Authorization = `Bearer ${await getAccessToken()}`;
      return axios(config);
    }
    return Promise.reject(error);
  }
);

function extractContactInfo(ticketContent) {
  const $ = cheerio.load(ticketContent || '');
  const contactInfo = { firstName: '', lastName: '', email: '', phone: '' };

  try {
    $('table tr').each((index, element) => {
      const cells = $(element).find('td');
      if (cells.length < 2) return;
      const label = $(cells[0]).text().trim();
      const value = $(cells[1]).text().trim();
      switch (label) {
        case 'First Name': contactInfo.firstName = value; break;
        case 'Last Name': contactInfo.lastName = value; break;
        case 'Company Email':
        case 'Email': contactInfo.email = value; break;
        case 'Phone': contactInfo.phone = value; break;
      }
    });

    const firstName = ticketContent.match(/First\s+Name[:\s]+([^\s\n<]+)/i);
    const lastName = ticketContent.match(/Last\s+Name[:\s]+([^\s\n<]+)/i);
    const email = ticketContent.match(/(?:Company\s+Email|Email)[:\s]+([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/i);
    const phone = ticketContent.match(/Phone[:\s]+([\d\-+()\s]+)/i);
    if (!contactInfo.firstName && firstName) contactInfo.firstName = firstName[1];
    if (!contactInfo.lastName && lastName) contactInfo.lastName = lastName[1];
    if (!contactInfo.email && email) contactInfo.email = email[1];
    if (!contactInfo.phone && phone) contactInfo.phone = phone[1].trim();

    if (!contactInfo.email) {
      const emails = ticketContent.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
      contactInfo.email = emails.find(value => {
        const normalized = value.toLowerCase();
        return !normalized.includes('elotouch.com') &&
          !normalized.includes('zendesk.com') &&
          !normalized.includes('noreply');
      }) || '';
    }

    $('[style*="background"], .highlight').each((index, element) => {
      const text = $(element).text().trim();
      if (!contactInfo.email && text.includes('@')) contactInfo.email = text;
    });
  } catch (error) {
    console.error('Error extracting contact info:', error);
  }

  for (const key of Object.keys(contactInfo)) contactInfo[key] = contactInfo[key].trim();
  return contactInfo;
}

function formatPhoneNumber(phone) {
  if (!phone) return null;
  const digits = phone.replace(/\D/g, '');
  const invalidAreaCodes = ['211', '311', '411', '511', '611', '711', '811', '911'];
  const fakePatterns = ['1234567890', '0987654321', '1111111111', '0000000000', '1231231234', '5555555555', '9999999999'];
  const isFake = value => /^([0-9])\1+$/.test(value) ||
    fakePatterns.includes(value) || /^([0-9])\1+$/.test(value.slice(-7));

  if (digits.length === 11 && digits.startsWith('1')) {
    const nationalNumber = digits.slice(1);
    if (invalidAreaCodes.includes(nationalNumber.slice(0, 3)) || isFake(nationalNumber)) return null;
    return `+${digits}`;
  }
  if (digits.length === 10) {
    const areaCode = digits.slice(0, 3);
    if (isFake(digits) || areaCode < '200' || areaCode > '999' || areaCode.startsWith('1') || invalidAreaCodes.includes(areaCode)) return null;
    return `+1${digits}`;
  }
  return null;
}

async function createUser(contactInfo) {
  const userData = {
    user: {
      name: `${contactInfo.firstName} ${contactInfo.lastName}`.trim(),
      email: contactInfo.email,
      role: 'end-user',
      verified: true
    }
  };
  const formattedPhone = formatPhoneNumber(contactInfo.phone);
  if (formattedPhone) userData.user.phone = formattedPhone;

  try {
    const response = await axios.post(
      `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
      userData,
      { headers: await getZendeskHeaders() }
    );
    return response.data.user;
  } catch (error) {
    if (error.response?.status === 422 && error.response?.data?.details?.phone) {
      delete userData.user.phone;
      const retry = await axios.post(
        `${ZENDESK_DOMAIN}/api/v2/users/create_or_update.json`,
        userData,
        { headers: await getZendeskHeaders() }
      );
      return retry.data.user;
    }
    throw error;
  }
}

async function getTicketDetails(ticketId) {
  const response = await axios.get(`${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json`, {
    headers: await getZendeskHeaders()
  });
  return response.data.ticket;
}

// Read all ticket comments so the trigger note is checked against actual comment privacy.
async function getTicketComments(ticketId) {
  const comments = [];
  let url = `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}/comments.json?per_page=100`;

  while (url) {
    const response = await axios.get(url, { headers: await getZendeskHeaders() });
    comments.push(...(response.data.comments || []));
    url = response.data.next_page || null;
  }
  return comments;
}

function isStartingMacroInternalNote(comment) {
  if (comment.public !== false) return false;
  const text = cheerio.load(comment.html_body || comment.body || '').text();
  const normalizedText = text.replace(/\s+/g, ' ').trim().toLowerCase();
  return STARTING_MACRO_NOTE_PATTERN.test(normalizedText);
}

// Free/public email providers: these users can't be tied to an organization by domain.
const PUBLIC_EMAIL_DOMAINS = new Set([
  'gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'hotmail.com', 'outlook.com',
  'live.com', 'msn.com', 'aol.com', 'icloud.com', 'me.com', 'mac.com', 'protonmail.com',
  'proton.me', 'gmx.com', 'mail.com', 'zoho.com', 'yandex.com'
]);

function getPublicEmailDomain(email) {
  const domain = String(email || '').split('@').pop().trim().toLowerCase();
  return PUBLIC_EMAIL_DOMAINS.has(domain) ? domain : null;
}

async function updateTicketRequester(ticketId, userId, contactInfo) {
  const publicDomain = getPublicEmailDomain(contactInfo.email);
  const warningLines = publicDomain ? [
    '⚠️ WARNING: PUBLIC EMAIL DOMAIN',
    `This user signed up with @${publicDomain}, a free email provider, not a company domain. ` +
      "The account can't be tied to an organization automatically and needs manual approval.",
    "Before approving: confirm the customer's company and that they're an authorized Elo customer.",
    ''
  ] : [];

  const noteBody = [
    ...warningLines,
    'Contact information processed and user assigned automatically for new approval process.',
    '',
    `First Name: ${contactInfo.firstName || '(not found)'}`,
    `Last Name: ${contactInfo.lastName || '(not found)'}`,
    `Email: ${contactInfo.email || '(not found)'}`
  ].join('\n');

  const updateData = {
    ticket: {
      requester_id: userId,
      assignee_id: ASSIGNEE_ID,
      group_id: Number.parseInt(TARGET_GROUP_ID, 10),
      additional_tags: [PROCESSED_TAG],
      comment: {
        body: noteBody,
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
}

async function verifyMacro(macroId) {
  try {
    const response = await axios.get(`${ZENDESK_DOMAIN}/api/v2/macros/${macroId}.json`, {
      headers: await getZendeskHeaders()
    });
    return response.data.macro;
  } catch (error) {
    console.error('Error verifying macro:', error.response?.data || error.message);
    return null;
  }
}

async function applyMacro(ticketId, macroId) {
  const previewResponse = await axios.get(
    `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}/macros/${macroId}/apply.json`,
    { headers: await getZendeskHeaders() }
  );
  const result = previewResponse.data?.result;
  const macroTicketChanges = result?.ticket;

  if (!macroTicketChanges || Object.keys(macroTicketChanges).length === 0) {
    throw new Error(`Zendesk returned no applicable changes for macro ${macroId}`);
  }

  const payload = { ...macroTicketChanges };
  // Zendesk returns the macro's comment separately from the ticket changes; include it so it posts.
  if (result.comment && (result.comment.html_body || result.comment.body)) {
    payload.comment = {
      html_body: result.comment.html_body || result.comment.body,
      public: result.comment.public
    };
  }

  // Swap need_auth -> pending_auth (and mark ev_processed) in the same update as the macro.
  // The macro payload carries the full tag list, so editing it here is atomic and can't be overwritten.
  // (additional_tags / remove_tags are silently ignored on the single-ticket endpoint.)
  if (Array.isArray(payload.tags)) {
    payload.tags = [...new Set(
      payload.tags
        .filter(tag => String(tag).toLowerCase() !== TARGET_TAG)
        .concat([PENDING_AUTH_TAG, PROCESSED_TAG])
    )];
  }

  // Always end assigned to "Zendesk Agent", even if the macro payload carries a different assignee.
  payload.assignee_id = ASSIGNEE_ID;

  // Log a summary only: the full payload is ~500 lines and trips Railway's log rate limit.
  console.log(`Macro ${macroId} payload for ticket ${ticketId}: status=${payload.status}, ` +
    `assignee=${payload.assignee_id}, group=${payload.group_id}, ` +
    `tags=${JSON.stringify(payload.tags)}, comment=${payload.comment ? (payload.comment.public ? 'public' : 'internal') : 'none'}`);
  const response = await axios.put(
    `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}.json`,
    { ticket: payload },
    { headers: await getZendeskHeaders() }
  );
  return response.data;
}

// Ensure need_auth -> pending_auth using the dedicated Tags API (fallback / verification).
async function markAuthPending(ticketId, currentTags) {
  const tags = (currentTags || []).map(tag => String(tag).toLowerCase());
  if (!tags.includes(TARGET_TAG) && tags.includes(PENDING_AUTH_TAG)) {
    console.log(`Ticket ${ticketId}: tags swapped "${TARGET_TAG}" -> "${PENDING_AUTH_TAG}"`);
    return;
  }

  const headers = await getZendeskHeaders();
  const tagsUrl = `${ZENDESK_DOMAIN}/api/v2/tickets/${ticketId}/tags.json`;
  await axios.put(tagsUrl, { tags: [PENDING_AUTH_TAG, PROCESSED_TAG] }, { headers });
  const response = await axios.delete(tagsUrl, { headers, data: { tags: [TARGET_TAG] } });

  const finalTags = (response.data?.tags || []).map(tag => String(tag).toLowerCase());
  if (finalTags.includes(TARGET_TAG) || !finalTags.includes(PENDING_AUTH_TAG)) {
    throw new Error(`Tag swap failed on ticket ${ticketId}; tags now: ${finalTags.join(', ')}`);
  }
  console.log(`Ticket ${ticketId}: tags swapped "${TARGET_TAG}" -> "${PENDING_AUTH_TAG}" via Tags API`);
}

async function processTicket(ticketId) {
  if (recentlyProcessed.has(ticketId)) {
    return { success: false, reason: 'Recently processed (cooldown)' };
  }

  try {
    console.log(`Processing ticket ${ticketId}`);
    const ticket = await getTicketDetails(ticketId);
    const tags = new Set((Array.isArray(ticket.tags) ? ticket.tags : [])
      .map(tag => String(tag).trim().toLowerCase()));

    // Both conditions are required: the need_auth tag AND the exact internal note.
    if (!tags.has(TARGET_TAG)) {
      return { success: false, reason: `Missing required tag: ${TARGET_TAG}` };
    }
    if (tags.has(PENDING_AUTH_TAG)) {
      return { success: false, reason: `Ticket has ${PENDING_AUTH_TAG} tag` };
    }
    // ev_processed is no longer a gate: a run that fails after step 1 must be retryable.
    // The need_auth -> pending_auth swap is what prevents double processing.

    const comments = await getTicketComments(ticketId);
    if (!comments.some(isStartingMacroInternalNote)) {
      return { success: false, reason: `Missing internal note: ${STARTING_MACRO_NOTE}` };
    }

    recentlyProcessed.set(ticketId, Date.now());
    const ticketContent = [ticket.description || '', ...comments.map(comment => comment.html_body || comment.body || '')].join(' ');
    const contactInfo = extractContactInfo(ticketContent);
    if (!contactInfo.email || (!contactInfo.firstName && !contactInfo.lastName)) {
      recentlyProcessed.delete(ticketId);
      return { success: false, reason: 'Incomplete contact details' };
    }

    const user = await createUser(contactInfo);
    console.log(`Created/updated user: ${user.id} (${user.email})`);
    await updateTicketRequester(ticketId, user.id, contactInfo);

    const macro = await verifyMacro(MACRO_ID);
    if (!macro) throw new Error(`Macro ${MACRO_ID} not found or inaccessible`);
    if (macro.active === false) throw new Error(`Macro ${MACRO_ID} is inactive`);
    console.log(`Applying EV4 macro ${MACRO_ID} to ticket ${ticketId}`);
    const macroResponse = await applyMacro(ticketId, MACRO_ID);

    // Only after the macro succeeds: confirm need_auth -> pending_auth (falls back to Tags API)
    await markAuthPending(ticketId, macroResponse?.ticket?.tags);

    return { success: true, ticketId, userId: user.id, userEmail: user.email, contactInfo, macroId: MACRO_ID };
  } catch (error) {
    recentlyProcessed.delete(ticketId);
    console.error(`Error processing ticket ${ticketId}:`, error.response?.data || error.message);
    return { success: false, reason: error.message };
  }
}

app.post('/webhook/zendesk', verifyZendeskSignature, async (req, res) => {
  const rawId = req.body?.ticket?.id;
  const ticketId = Number.parseInt(rawId, 10);
  if (!rawId || !Number.isInteger(ticketId) || ticketId <= 0) {
    return res.status(400).json({ error: 'Invalid or missing ticket ID' });
  }
  const result = await processTicket(ticketId);
  return res.json({ success: result.success, ticketId, result });
});

app.post('/process-ticket/:ticketId', verifyAdminSecret, async (req, res) => {
  const ticketId = Number.parseInt(req.params.ticketId, 10);
  if (!Number.isInteger(ticketId) || ticketId <= 0) {
    return res.status(400).json({ error: 'Invalid ticket ID' });
  }
  const result = await processTicket(ticketId);
  return res.json({ success: result.success, ticketId, result });
});

app.get('/test-macro/:macroId', verifyAdminSecret, async (req, res) => {
  try {
    const macroId = Number.parseInt(req.params.macroId, 10);
    if (!Number.isInteger(macroId) || macroId <= 0) {
      return res.status(400).json({ error: 'Invalid macro ID' });
    }
    const response = await axios.get(`${ZENDESK_DOMAIN}/api/v2/macros/${macroId}.json`, {
      headers: await getZendeskHeaders()
    });
    const macro = response.data.macro;
    return res.json({ success: true, macro: {
      id: macro.id,
      title: macro.title,
      active: macro.active,
      actions: macro.actions,
      description: macro.description
    } });
  } catch (error) {
    console.error('Test macro error:', error.response?.data || error.message);
    return res.status(500).json({ success: false, error: 'Unable to retrieve macro' });
  }
});

app.get('/test-auth', verifyAdminSecret, async (req, res) => {
  try {
    const response = await axios.get(`${ZENDESK_DOMAIN}/api/v2/users/me.json`, {
      headers: await getZendeskHeaders()
    });
    return res.json({
      success: true,
      authenticated_as: response.data.user.email,
      user_id: response.data.user.id,
      role: response.data.user.role
    });
  } catch (error) {
    console.error('Test auth error:', error.response?.data || error.message);
    return res.status(500).json({ success: false, error: 'Authentication test failed' });
  }
});

app.get('/health', (req, res) => res.json({ status: 'healthy', timestamp: new Date().toISOString() }));

const server = app.listen(PORT, () => {
  console.log(`Zendesk Contact Creator running on port ${PORT}`);
  console.log(`Webhook endpoint: http://localhost:${PORT}/webhook/zendesk`);
});

module.exports = app;
