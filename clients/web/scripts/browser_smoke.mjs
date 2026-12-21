// Real-browser smoke test: two Chrome profiles exchange one message each way through a real relay.
//
// The unit tests run in Node, where the page's Content-Security-Policy does not apply and Node
// globals such as `Buffer` exist. This script loads the built `dist/` in headless Chrome instead,
// so a build that only works under Node fails here.
//
// It needs no npm packages: it drives Chrome over the DevTools protocol with Node's built-in
// WebSocket (Node 22+).
//
// Environment:
//   DIST_DIR    built web client            (default: ./dist)
//   RELAY_BIN   relay executable            (default: ../../target/debug/relay)
//   CHROME_BIN  Chrome or Chromium binary   (default: the first one found)
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const RELAY_WS_PORT = 8000; // the web client's built-in default relay is ws://localhost:8000
const RELAY_P2P_PORT = 4801;
const PAGE_PORT = 4873;
const DEBUG_PORTS = { alice: 9331, bob: 9332 };
const STEP_TIMEOUT_MS = 60_000;

const distDir = path.resolve(process.env.DIST_DIR ?? 'dist');
const relayBin = path.resolve(process.env.RELAY_BIN ?? '../../target/debug/relay');
const chromeBin =
    process.env.CHROME_BIN ??
    [
        '/usr/bin/google-chrome',
        '/usr/bin/chromium-browser',
        '/usr/bin/chromium',
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    ].find((candidate) => existsSync(candidate));

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm' };
const children = [];
const tempDirs = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fail(message) {
    throw new Error(message);
}

function servePage() {
    const server = createServer((request, response) => {
        const relative = decodeURIComponent(new URL(request.url, 'http://localhost').pathname);
        const file = path.join(distDir, relative === '/' ? 'index.html' : relative);
        if (!file.startsWith(distDir) || !existsSync(file)) {
            response.writeHead(404).end();
            return;
        }
        response.writeHead(200, { 'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream' });
        response.end(readFileSync(file));
    });
    return new Promise((resolve) => server.listen(PAGE_PORT, '127.0.0.1', () => resolve(server)));
}

async function startRelay() {
    const relay = spawn(
        relayBin,
        ['--listen', `/ip4/127.0.0.1/tcp/${RELAY_P2P_PORT}`, '--ws-listen', `127.0.0.1:${RELAY_WS_PORT}`],
        { stdio: 'ignore' },
    );
    children.push(relay);
    const deadline = Date.now() + STEP_TIMEOUT_MS;
    while (Date.now() < deadline) {
        const opened = await new Promise((resolve) => {
            const probe = new WebSocket(`ws://127.0.0.1:${RELAY_WS_PORT}`);
            probe.onopen = () => {
                probe.close();
                resolve(true);
            };
            probe.onerror = () => resolve(false);
        });
        if (opened) return;
        await sleep(250);
    }
    fail('the relay did not start listening');
}

/** Launch one headless Chrome with its own profile and open the page in it. */
async function openBrowser(name) {
    const profile = mkdtempSync(path.join(tmpdir(), `browser-smoke-${name}-`));
    tempDirs.push(profile);
    const flags = ['--headless=new', '--disable-gpu', `--user-data-dir=${profile}`, `--remote-debugging-port=${DEBUG_PORTS[name]}`];
    // Hosted CI runners do not allow Chrome's sandbox; the page under test is our own build.
    if (process.env.CI) flags.push('--no-sandbox');
    const chrome = spawn(chromeBin, [...flags, 'about:blank'], { stdio: 'ignore' });
    children.push(chrome);

    let target;
    const deadline = Date.now() + STEP_TIMEOUT_MS;
    while (!target && Date.now() < deadline) {
        await sleep(200);
        try {
            const targets = await (await fetch(`http://127.0.0.1:${DEBUG_PORTS[name]}/json`)).json();
            target = targets.find((entry) => entry.type === 'page');
        } catch {
            // Chrome is still starting.
        }
    }
    if (!target) fail(`${name}: Chrome did not start`);

    const socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((resolve) => (socket.onopen = resolve));
    let nextId = 0;
    const pending = new Map();
    const problems = [];
    socket.onmessage = (event) => {
        const message = JSON.parse(event.data);
        if (message.id && pending.has(message.id)) {
            pending.get(message.id)(message);
            pending.delete(message.id);
        } else if (message.method === 'Runtime.exceptionThrown') {
            const details = message.params.exceptionDetails;
            problems.push(String(details.exception?.description ?? details.text).slice(0, 300));
        } else if (message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') {
            problems.push(message.params.args.map((arg) => arg.value ?? arg.description ?? '').join(' ').slice(0, 300));
        }
    };
    const call = (method, params = {}) =>
        new Promise((resolve) => {
            const id = ++nextId;
            pending.set(id, resolve);
            socket.send(JSON.stringify({ id, method, params }));
        });
    const evaluate = async (expression) =>
        (await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;

    await call('Runtime.enable');
    await call('Page.navigate', { url: `http://127.0.0.1:${PAGE_PORT}/` });
    return { name, evaluate, problems };
}

/** Poll `expression` in the page until it is truthy; fail with what the page shows otherwise. */
async function waitFor(browser, expression, what) {
    const deadline = Date.now() + STEP_TIMEOUT_MS;
    while (Date.now() < deadline) {
        const value = await browser.evaluate(expression);
        if (value) return value;
        await sleep(500);
    }
    const shown = String(await browser.evaluate('document.body.innerText')).replace(/\s+/g, ' ').slice(0, 500);
    fail(`${browser.name}: timed out waiting for ${what}\n  page shows: ${shown}\n  page errors: ${browser.problems.join(' | ') || 'none'}`);
}

const typeInto = (selector, value) => `(() => {
    const element = document.querySelector(${JSON.stringify(selector)});
    if (!element) return false;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(element, ${JSON.stringify(value)});
    element.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
})()`;
const clickButton = (label) => `(() => {
    const button = [...document.querySelectorAll('button')].find((entry) => entry.textContent.trim() === ${JSON.stringify(label)});
    if (!button || button.disabled) return false;
    button.click();
    return true;
})()`;
const pageShows = (text) => `document.body.innerText.includes(${JSON.stringify(text)})`;
const RECIPIENT_ID = `(() => {
    const element = document.querySelector('.rail-recipient-id code');
    return element ? element.textContent.trim() : null;
})()`;

async function sendMessage(from, recipientId, text) {
    await waitFor(from, typeInto('input[aria-label="Recipient ID"]', recipientId), 'the recipient field');
    await waitFor(from, typeInto('input[placeholder="Type a message"]', text), 'the message field');
    await waitFor(from, clickButton('Send'), 'an enabled Send button');
}

async function main() {
    if (!chromeBin) fail('no Chrome found; set CHROME_BIN');
    if (!existsSync(path.join(distDir, 'index.html'))) fail(`no built web client at ${distDir}; run npm run build`);
    if (!existsSync(relayBin)) fail(`no relay binary at ${relayBin}; run cargo build -p relay`);

    const server = await servePage();
    try {
        await startRelay();
        const alice = await openBrowser('alice');
        const bob = await openBrowser('bob');

        const aliceId = await waitFor(alice, RECIPIENT_ID, 'an identity');
        const bobId = await waitFor(bob, RECIPIENT_ID, 'an identity');
        if (aliceId === bobId) fail('both profiles got the same identity');
        await waitFor(alice, pageShows('Relay connected'), 'a relay connection');
        await waitFor(bob, pageShows('Relay connected'), 'a relay connection');

        await sendMessage(alice, bobId, 'smoke: alice to bob');
        await waitFor(bob, pageShows('smoke: alice to bob'), "alice's message");
        await sendMessage(bob, aliceId, 'smoke: bob to alice');
        await waitFor(alice, pageShows('smoke: bob to alice'), "bob's message");

        console.log('browser smoke: two profiles exchanged a message each way');
    } finally {
        server.close();
    }
}

let exitCode = 0;
try {
    await main();
} catch (error) {
    console.error(`browser smoke FAILED: ${error.message}`);
    exitCode = 1;
} finally {
    for (const child of children) child.kill();
    await sleep(300);
    for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true });
}
process.exit(exitCode);
