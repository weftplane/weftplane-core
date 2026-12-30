export const BASE_URL = (__ENV.BASE_URL || 'http://127.0.0.1:8081').replace(/\/+$/, '');
export const TOKEN = __ENV.CORE_TOKEN || '';
export const WORKSPACE = __ENV.WORKSPACE || 'default';
export const PROJECT = __ENV.PROJECT || 'default';

export const loadThresholds = {
  http_req_failed: [`rate<${__ENV.FAIL_RATE || '0.01'}`],
  http_req_duration: [`p(95)<${__ENV.P95_MS || '500'}`, `p(99)<${__ENV.P99_MS || '1500'}`],
  checks: ['rate>0.99'],
};

export function requireAuth() {
  if (!TOKEN) {
    throw new Error('CORE_TOKEN is required: set it to a bootstrap/API access token before running authenticated k6 profiles');
  }
}

export function authParams(extraHeaders, extraParams) {
  requireAuth();
  const headers = Object.assign(
    { Authorization: `Bearer ${TOKEN}`, Accept: 'application/json' },
    extraHeaders || {}
  );
  return Object.assign({}, extraParams || {}, { headers });
}

export function jsonHeaders(prefix) {
  return {
    'Content-Type': 'application/json',
    'Idempotency-Key': idempotencyKey(prefix || 'k6'),
  };
}

export function randomToken(n) {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  for (let i = 0; i < n; i += 1) {
    out += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return out;
}

export function idempotencyKey(prefix) {
  return `${prefix || 'k6'}-${Date.now().toString(36)}-${randomToken(10)}`;
}

export function uniqueWorkspaceName() {
  return `wb-${Date.now().toString(36).slice(-8)}-${randomToken(6)}`;
}
