import http from 'k6/http';
import { check, sleep } from 'k6';
import {
  BASE_URL,
  WORKSPACE,
  PROJECT,
  authParams,
  jsonHeaders,
  requireAuth,
  uniqueWorkspaceName,
  loadThresholds,
} from './common.js';

export const options = {
  scenarios: {
    read_heavy: {
      executor: 'constant-vus',
      vus: Number(__ENV.VUS || 10),
      duration: __ENV.DURATION || '30s',
    },
  },
  thresholds: loadThresholds,
};

export function setup() {
  requireAuth();
}

const reads = [
  '/v1/whoami',
  '/v1/workspaces?limit=25',
  `/v1/workspaces/${WORKSPACE}?fields=id,name,displayName,status`,
  `/v1/workspaces/${WORKSPACE}/projects?limit=25`,
  `/v1/workspaces/${WORKSPACE}/projects/${PROJECT}`,
  `/v1/workspaces/${WORKSPACE}/audit?limit=25`,
  `/v1/workspaces/${WORKSPACE}/events?limit=25`,
  // Release listing is cluster-backed (503 without a cluster); covered by
  // the handler integration tests, not this cluster-less profile.
  '/v1/audit?limit=25',
];

function doRead() {
  const path = reads[Math.floor(Math.random() * reads.length)];
  const res = http.get(`${BASE_URL}${path}`, authParams({}, { tags: { endpoint: 'read' } }));
  check(res, {
    [`GET ${path} -> 200`]: (r) => r && r.status === 200,
  });
}

function doWrite() {
  const headers = Object.assign({}, jsonHeaders('read-heavy'), {});
  const res = http.patch(
    `${BASE_URL}/v1/workspaces/${WORKSPACE}`,
    JSON.stringify({ displayName: `load-${uniqueWorkspaceName()}` }),
    authParams(headers, { tags: { endpoint: 'workspace-patch' } })
  );
  check(res, {
    'PATCH workspace -> 200': (r) => r && r.status === 200,
  });
}

export default function () {
  // 80/20 read/write traffic mix.
  if (Math.random() < 0.8) {
    doRead();
  } else {
    doWrite();
  }
  sleep(0.05 + Math.random() * 0.15);
}
