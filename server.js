'use strict';

const http = require('node:http');
const path = require('node:path');
const { spawn } = require('node:child_process');

const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
if (nodeMajor < 22 || (nodeMajor === 22 && nodeMinor < 5)) {
  throw new Error('Node.js 22.5 or newer is required for SQLite storage.');
}

function readPort(name, fallback) {
  const value = process.env[name];
  if (value === undefined || value === '') return fallback;
  if (!/^\d+$/.test(value)) throw new Error(`${name} must be a port number.`);
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${name} must be between 1 and 65535.`);
  }
  return port;
}

const publicPort = readPort('PORT', 8080);
const backendPort = readPort('LMS_BACKEND_PORT', 8081);
const host = process.env.HOST || '127.0.0.1';

if (publicPort === backendPort) {
  throw new Error('PORT and LMS_BACKEND_PORT must be different.');
}

const powershell = process.platform === 'win32' ? 'powershell.exe' : 'pwsh';
const backend = spawn(powershell, [
  '-NoProfile',
  '-ExecutionPolicy',
  'Bypass',
  '-File',
  path.join(__dirname, 'server.ps1'),
  '-Port',
  String(backendPort)
], {
  stdio: 'inherit',
  windowsHide: true
});

let server;
let shuttingDown = false;

function stop(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (server?.listening) server.close();
  if (backend.exitCode === null && !backend.killed) backend.kill();
  process.exitCode = exitCode;
}

function checkBackend() {
  return new Promise((resolve) => {
    const request = http.get({
      hostname: 'localhost',
      port: backendPort,
      path: '/api/health',
      timeout: 1000
    }, (response) => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => { body += chunk; });
      response.on('end', () => {
        try {
          resolve(response.statusCode === 200 && JSON.parse(body).status === 'ok');
        } catch {
          resolve(false);
        }
      });
    });
    request.on('timeout', () => request.destroy());
    request.on('error', () => resolve(false));
  });
}

async function waitForBackend() {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    if (shuttingDown) throw new Error('The PowerShell backend could not be started.');
    if (backend.exitCode !== null) {
      throw new Error(`The PowerShell backend exited with code ${backend.exitCode}.`);
    }
    if (await checkBackend()) return;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error('The PowerShell backend did not become healthy within 30 seconds.');
}

function proxyRequest(request, response) {
  const headers = { ...request.headers, host: `localhost:${backendPort}` };
  delete headers.connection;
  delete headers['proxy-connection'];
  delete headers['keep-alive'];
  delete headers.upgrade;

  const upstream = http.request({
    hostname: 'localhost',
    port: backendPort,
    path: request.url,
    method: request.method,
    headers
  }, (upstreamResponse) => {
    response.writeHead(upstreamResponse.statusCode || 502, upstreamResponse.headers);
    upstreamResponse.pipe(response);
  });

  upstream.on('error', (error) => {
    console.error(`Backend request failed: ${error.message}`);
    if (!response.headersSent) {
      response.writeHead(502, { 'content-type': 'application/json; charset=utf-8' });
      response.end('{"error":"The application server is unavailable."}');
    } else {
      response.destroy(error);
    }
  });

  request.on('aborted', () => upstream.destroy());
  response.on('close', () => {
    if (!response.writableEnded) upstream.destroy();
  });
  request.pipe(upstream);
}

async function main() {
  backend.on('error', (error) => {
    console.error(`Could not start ${powershell}: ${error.message}`);
    stop(1);
  });
  backend.on('exit', (code, signal) => {
    if (!shuttingDown) {
      console.error(`The PowerShell backend stopped (${signal || `exit code ${code}`}).`);
      stop(code || 1);
    }
  });

  await waitForBackend();
  if (shuttingDown) return;

  server = http.createServer(proxyRequest);
  server.on('error', (error) => {
    console.error(`Could not start the Node.js server: ${error.message}`);
    stop(1);
  });
  server.listen(publicPort, host, () => {
    console.log(`Node.js server listening at http://${host}:${publicPort}`);
  });
}

process.on('SIGINT', () => stop());
process.on('SIGTERM', () => stop());

main().catch((error) => {
  console.error(error.message);
  stop(1);
});
