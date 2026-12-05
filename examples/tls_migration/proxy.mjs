// A read-only HTTP origin behind two TLS listeners. Control travels over stdin.
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { once } from 'node:events';

const host = '127.0.0.1';
const [certFile, keyFile] = process.argv.slice(2);
const tls = {
  cert: readFileSync(certFile),
  key: readFileSync(keyFile),
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
};

async function listen(server) {
  server.listen(0, host);
  await once(server, 'listening');
  return server.address().port;
}

const origin = http.createServer((request, response) => {
  if (request.method !== 'GET' || request.url !== '/document') {
    response.writeHead(404).end();
    return;
  }
  response.end('Archive document 42\n');
});
const originPort = await listen(origin);

function forward(request, response) {
  if (request.method !== 'GET' || request.url !== '/document') {
    response.writeHead(404).end();
    return;
  }
  http.get({ host, port: originPort, path: '/document' }, upstream => {
    response.writeHead(upstream.statusCode, {
      'Content-Length': upstream.headers['content-length'],
      'Connection': 'close',
    });
    upstream.pipe(response);
  }).on('error', () => response.writeHead(502).end());
}

const groups = new Map([
  ['classical_only', 'X25519'],
  ['hybrid', 'X25519MLKEM768:X25519'],
]);
const proxies = new Map();
const ports = {};
for (const target of ['primary', 'canary']) {
  const server = https.createServer({ ...tls, ecdhCurve: groups.get('classical_only') }, forward);
  ports[target] = await listen(server);
  proxies.set(target, server);
}
console.log(JSON.stringify(ports));

for await (const line of createInterface({ input: process.stdin })) {
  const { target, profile } = JSON.parse(line);
  if (!proxies.has(target) || !groups.has(profile)) throw Error('Unknown TLS setting');
  proxies.get(target).setSecureContext({ ...tls, ecdhCurve: groups.get(profile) });
  console.log(JSON.stringify({ target, profile }));
}
for (const server of [...proxies.values(), origin]) server.close();
