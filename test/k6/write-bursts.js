import http from 'k6/http';
import { check } from 'k6';
import {
  BASE_URL,
  authParams,
  jsonHeaders,
  requireAuth,
  uniqueWorkspaceName,
  loadThresholds,
} from './common.js';

export const options = {
  scenarios: {
    write_bursts: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE || 10),
      timeUnit: '1s',
      duration: __ENV.DURATION || '20s',
      preAllocatedVUs: Number(__ENV.VUS || 10),
      maxVUs: Number(__ENV.MAX_VUS || 40),
    },
  },
  thresholds: Object.assign({}, loadThresholds, {
    http_req_duration: ['p(95)<750', 'p(99)<2000'],
  }),
};

export function setup() {
  requireAuth();
}

export default function () {
  const name = uniqueWorkspaceName();
  const base = `${BASE_URL}/v1/workspaces/${name}`;

  const created = http.post(
    `${BASE_URL}/v1/workspaces`,
    JSON.stringify({ name, displayName: `burst-${name}` }),
    authParams(Object.assign({}, jsonHeaders('write-create')), { tags: { endpoint: 'workspace-create' } })
  );
  if (!check(created, { 'POST workspace -> 201': (r) => r && r.status === 201 })) {
    return;
  }

  const patched = http.patch(
    base,
    JSON.stringify({ displayName: `burst-updated-${name}` }),
    authParams(Object.assign({}, jsonHeaders('write-patch')), { tags: { endpoint: 'workspace-patch' } })
  );
  check(patched, { 'PATCH workspace -> 200': (r) => r && r.status === 200 });

  const deleted = http.del(
    base,
    null,
    authParams(Object.assign({}, jsonHeaders('write-delete')), { tags: { endpoint: 'workspace-delete' } })
  );
  check(deleted, { 'DELETE workspace -> 200': (r) => r && r.status === 200 });
}
