import http from 'k6/http';
import { check } from 'k6';
import { BASE_URL, loadThresholds } from './common.js';

// /v1/whoami and /v1/workspaces are probed unauthenticated and must answer 401.
http.setResponseCallback(http.expectedStatuses(200, 401));

export const options = {
  vus: 1,
  iterations: 5,
  thresholds: Object.assign({}, loadThresholds, {
    http_req_duration: ['p(95)<300', 'p(99)<1000'],
  }),
};

const endpoints = [
  ['/healthz', 200],
  ['/readyz', 200],
  ['/metrics', 200],
  ['/.well-known/jwks.json', 200],
  ['/v1/whoami', 401],
  ['/v1/workspaces', 401],
];

export default function () {
  for (const [path, want] of endpoints) {
    const res = http.get(`${BASE_URL}${path}`, {
      tags: { endpoint: path },
      headers: { Accept: path === '/metrics' ? 'text/plain' : 'application/json' },
    });
    check(res, {
      [`${path} -> ${want}`]: (r) => r && r.status === want,
      [`${path} X-Request-Id`]: (r) => {
        if (!r || !r.headers) return false;
        return Boolean(r.headers['X-Request-Id'] || r.headers['x-request-id']);
      },
    });
    if (path === '/metrics') {
      check(res, {
        'metrics expose core collectors': (r) => Boolean(r && r.body && r.body.indexOf('core_') >= 0),
      });
    }
    if (path === '/.well-known/jwks.json') {
      check(res, {
        'jwks carries keys array': (r) => {
          if (!r || !r.body) return false;
          try {
            const doc = r.json();
            return Array.isArray(doc.keys) && doc.keys.length > 0;
          } catch (e) {
            return false;
          }
        },
      });
    }
  }
}
