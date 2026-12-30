import http from 'k6/http';
import ws from 'k6/ws';
import { check } from 'k6';
import { BASE_URL, TOKEN, WORKSPACE, authParams, idempotencyKey, loadThresholds } from './common.js';

const STREAM_WORKSPACE = __ENV.STREAM_WORKSPACE || WORKSPACE;
const STREAM_NAMESPACE = __ENV.STREAM_NAMESPACE || '';
const STREAM_RELEASE = __ENV.STREAM_RELEASE || '';
const HOLD_MS = Number(__ENV.HOLD_MS || 10000);
const configured = Boolean(TOKEN && STREAM_NAMESPACE && STREAM_RELEASE);

export const options = configured
  ? {
      scenarios: {
        stream_soak: {
          executor: 'ramping-vus',
          startVUs: 0,
          stages: [
            { duration: __ENV.RAMP_UP || '5s', target: Number(__ENV.VUS || 5) },
            { duration: __ENV.DURATION || '30s', target: Number(__ENV.VUS || 5) },
            { duration: __ENV.RAMP_DOWN || '5s', target: 0 },
          ],
        },
      },
      thresholds: Object.assign({}, loadThresholds, {
        ws_connecting: ['p(95)<1000'],
      }),
    }
  : { vus: 1, iterations: 1 };

export default function () {
  if (!configured) {
    console.warn(
      'stream-soak skipped: set CORE_TOKEN, STREAM_NAMESPACE, STREAM_RELEASE (and optionally STREAM_WORKSPACE)'
    );
    return;
  }

  const ticketURL = `${BASE_URL}/v1/workspaces/${STREAM_WORKSPACE}/releases/${STREAM_NAMESPACE}/${STREAM_RELEASE}/logs/ticket`;
  const ticketRes = http.post(
    ticketURL,
    '{}',
    authParams(
      {
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey('stream-soak'),
      },
      { tags: { endpoint: 'logs-ticket' } }
    )
  );
  if (!check(ticketRes, { 'POST logs ticket -> 201': (r) => r && r.status === 201 })) {
    return;
  }
  let ticket;
  try {
    ticket = ticketRes.json('ticket');
  } catch (e) {
    ticket = '';
  }
  if (!check(ticket, { 'log ticket present': (t) => Boolean(t) })) {
    return;
  }

  const wsBase = BASE_URL.replace(/^http/, 'ws');
  const wsURL = `${wsBase}/v1/workspaces/${STREAM_WORKSPACE}/releases/${STREAM_NAMESPACE}/${STREAM_RELEASE}/logs?ticket=${encodeURIComponent(ticket)}&tail=20`;
  const res = ws.connect(wsURL, { tags: { endpoint: 'logs-ws' } }, function (socket) {
    socket.on('open', () => {
      check(true, { 'ws stream opened': () => true });
    });
    socket.on('message', (msg) => {
      check(msg, { 'ws log frame received': (m) => m !== undefined && m !== null });
    });
    socket.on('error', (err) => {
      console.error(`ws stream error: ${err && err.error ? err.error() : err}`);
    });
    socket.setTimeout(() => socket.close(), HOLD_MS);
  });
  check(res, { 'ws handshake 101': (r) => r && r.status === 101 });
}
