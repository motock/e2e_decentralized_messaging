// Real-browser smoke test: three Chrome profiles talk through a real relay. It covers a message
// each way, a second new contact reaching the same person, a reload, a three-person group (with a
// member removed, added back, and another leaving), and linking a second device that then receives
// the account's mail.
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
const DEBUG_PORTS = { alice: 9331, bob: 9332, carol: 9333 };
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
    // Three people's activity is packed into about a minute here, which is far more than the
    // relay's default allowance of 60 operations a minute per mailbox. The limit has its own
    // tests in the relay; this scenario is not about it.
    const relay = spawn(
        relayBin,
        [
            '--listen',
            `/ip4/127.0.0.1/tcp/${RELAY_P2P_PORT}`,
            '--ws-listen',
            `127.0.0.1:${RELAY_WS_PORT}`,
            '--ws-rate-limit',
            '600',
        ],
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
    return { name, evaluate, problems, reload: () => call('Page.reload') };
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
const clickTestId = (testId) => `(() => {
    const element = document.querySelector(${JSON.stringify(`[data-testid="${testId}"]`)});
    if (!element || element.disabled) return false;
    element.click();
    return true;
})()`;
const hasTestId = (testId) => `!!document.querySelector(${JSON.stringify(`[data-testid="${testId}"]`)})`;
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

/** Wait until the profile has an identity and a relay connection; returns its recipient ID. */
async function ready(browser) {
    const id = await waitFor(browser, RECIPIENT_ID, 'an identity');
    await waitFor(browser, pageShows('Relay connected'), 'a relay connection');
    return id;
}

/** One profile creates a group and adds the others, which sends each of them an invitation. */
async function createGroupAndInvite(browser, otherIds) {
    await waitFor(browser, clickButton('Group'), 'the Group view');
    await waitFor(browser, clickTestId('create-group-button'), 'the Create Group button');
    for (const id of otherIds) {
        await waitFor(browser, typeInto('input[placeholder="Recipient ID"]', id), 'the group member field');
        await waitFor(browser, clickTestId('add-peer-button'), 'the Add Peer button');
        await waitFor(browser, hasTestId(`remove-peer-${id}`), `group member ${id.slice(0, 8)}`);
    }
}

/** An invited profile joins the group `creatorId` made and ends up with every other member. */
async function joinInvitedGroup(browser, creatorId, otherIds) {
    await waitFor(browser, clickButton('Group'), 'the Group view');
    await waitFor(browser, pageShows('Invited by ' + creatorId), 'the invitation');
    await waitFor(browser, clickButton('Join'), 'the Join button');
    for (const id of otherIds) {
        await waitFor(browser, hasTestId(`remove-peer-${id}`), `group member ${id.slice(0, 8)}`);
    }
}

async function sendGroupMessage(from, text) {
    await waitFor(from, typeInto('input[placeholder="Type a group message"]', text), 'the group message field');
    await waitFor(from, clickTestId('group-send-button'), 'the group Send button');
}

const LINKING_CODE = `(() => {
    const code = [...document.querySelectorAll('code')].find((entry) => /^[0-9a-f]{66}$/.test(entry.textContent.trim()));
    return code ? code.textContent.trim() : null;
})()`;
const SAFETY_NUMBER = `(() => {
    const element = document.querySelector('[data-testid="link-safety-number"]');
    return element ? element.textContent.trim() : null;
})()`;
const tickSafetyNumberMatches = `(() => {
    const box = document.querySelector('input[aria-label="Safety number matches on both devices"]');
    if (!box) return false;
    if (!box.checked) box.click();
    return box.checked;
})()`;

/**
 * Link `newDevice` into `primary`'s account the way two people would: the new device shows its
 * code, the primary enters it, and each confirms the same safety number.
 */
async function linkDevice(newDevice, primary) {
    await waitFor(newDevice, clickButton('Link'), 'the Link view');
    await waitFor(primary, clickButton('Link'), 'the Link view');
    await waitFor(newDevice, clickButton('Show QR code (this device)'), 'the Show QR code button');
    const code = await waitFor(newDevice, LINKING_CODE, 'a linking code');
    await waitFor(primary, clickButton('Enter linking code (from other device)'), 'the Enter linking code button');
    await waitFor(primary, typeInto('input[aria-label="Linking code input"]', code), 'the linking code field');
    await waitFor(primary, clickButton('Continue'), 'an enabled Continue button');

    const onPrimary = await waitFor(primary, SAFETY_NUMBER, "the primary's safety number");
    const onNewDevice = await waitFor(newDevice, SAFETY_NUMBER, "the new device's safety number");
    if (onPrimary !== onNewDevice) fail('the two devices show different safety numbers');

    for (const device of [primary, newDevice]) {
        await waitFor(device, tickSafetyNumberMatches, 'the safety number checkbox');
        await waitFor(device, clickButton('Authorize device'), 'an enabled Authorize button');
        await waitFor(device, pageShows('Device linked successfully!'), 'the linked confirmation');
        await waitFor(device, clickButton('Direct'), 'the Direct view');
    }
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
        const carol = await openBrowser('carol');

        const aliceId = await ready(alice);
        const bobId = await ready(bob);
        const carolId = await ready(carol);
        if (new Set([aliceId, bobId, carolId]).size !== 3) fail('two profiles got the same identity');

        // A message each way.
        await sendMessage(alice, bobId, 'smoke: alice to bob');
        await waitFor(bob, pageShows('smoke: alice to bob'), "alice's message");
        await sendMessage(bob, aliceId, 'smoke: bob to alice');
        await waitFor(alice, pageShows('smoke: bob to alice'), "bob's message");
        console.log('browser smoke: two profiles exchanged a message each way');

        // A second new contact reaches the same person from the same published key bundle.
        await sendMessage(carol, bobId, 'smoke: carol to bob');
        await waitFor(bob, pageShows('smoke: carol to bob'), "carol's message (a second new contact)");
        console.log('browser smoke: a second new contact reached the same person');

        // A reload keeps the identity, the history and the session.
        await bob.reload();
        await sleep(1000);
        if ((await ready(bob)) !== bobId) fail('bob has a different identity after a reload');
        await waitFor(bob, pageShows('smoke: alice to bob'), 'the earlier message after a reload');
        await sendMessage(alice, bobId, 'smoke: alice to bob after reload');
        await waitFor(bob, pageShows('smoke: alice to bob after reload'), "alice's message after a reload");
        console.log('browser smoke: identity, history and session survived a reload');

        // A three-person group.
        await createGroupAndInvite(alice, [bobId, carolId]);
        await joinInvitedGroup(bob, aliceId, [aliceId, carolId]);
        await joinInvitedGroup(carol, aliceId, [aliceId, bobId]);
        await sendGroupMessage(alice, 'smoke: alice to the group');
        await waitFor(bob, pageShows('smoke: alice to the group'), "alice's group message");
        await waitFor(carol, pageShows('smoke: alice to the group'), "alice's group message");
        await sendGroupMessage(bob, 'smoke: bob to the group');
        await waitFor(alice, pageShows('smoke: bob to the group'), "bob's group message");
        await waitFor(carol, pageShows('smoke: bob to the group'), "bob's group message");
        console.log('browser smoke: three profiles exchanged group messages');

        // The creator removes a member: they are told, and the next message does not reach them.
        await waitFor(alice, clickTestId(`remove-peer-${carolId}`), "carol's Remove button");
        await waitFor(carol, hasTestId('group-removed-notice'), 'the notice of having been removed');
        await sendGroupMessage(alice, 'smoke: alice without carol');
        await waitFor(bob, pageShows('smoke: alice without carol'), "alice's message after the removal");
        await sleep(6000); // one more poll of carol's mailbox
        if (await carol.evaluate(pageShows('smoke: alice without carol'))) fail('a removed member read a later message');
        console.log('browser smoke: a removed member was told and read nothing more');

        // The creator adds them back: they join again and messages flow both ways.
        await waitFor(alice, clickTestId(`add-peer-${carolId}`), "carol's Add button");
        await joinInvitedGroup(carol, aliceId, [aliceId, bobId]);
        await sendGroupMessage(carol, 'smoke: carol is back');
        await waitFor(alice, pageShows('smoke: carol is back'), "carol's message after rejoining");
        await waitFor(bob, pageShows('smoke: carol is back'), "carol's message after rejoining");
        console.log('browser smoke: a removed member was added back and rejoined');

        // A member leaves: the creator's client takes them out and the others follow.
        await waitFor(bob, clickTestId('leave-group-button'), 'the Leave group button');
        await waitFor(bob, clickTestId('confirm-leave-button'), 'the button that confirms leaving');
        await waitFor(bob, hasTestId('group-left-notice'), 'the notice of having left');
        await waitFor(alice, `!${hasTestId(`member-${bobId}`)}`, "bob's removal from alice's member list");
        await waitFor(carol, `!${hasTestId(`member-${bobId}`)}`, "bob's removal from carol's member list");
        await sendGroupMessage(alice, 'smoke: alice after bob left');
        await waitFor(carol, pageShows('smoke: alice after bob left'), "alice's message after bob left");
        await sleep(6000); // one more poll of bob's mailbox
        if (await bob.evaluate(pageShows('smoke: alice after bob left'))) fail('a member who left read a later message');
        console.log('browser smoke: a member left and the others stopped sending to them');

        // Alice becomes a second device of bob's account. Carol learns bob's new device list when
        // she enters his id again, so she starts from a fresh page; her first message must then
        // reach both of bob's devices. The pause lets that lookup finish: a send that beats it
        // goes to the primary device only.
        await linkDevice(alice, bob);
        await carol.reload();
        await sleep(1000);
        await ready(carol);
        await waitFor(carol, typeInto('input[aria-label="Recipient ID"]', bobId), 'the recipient field');
        await sleep(2000);
        await sendMessage(carol, bobId, 'smoke: carol to both of bob\'s devices');
        await waitFor(bob, pageShows("smoke: carol to both of bob's devices"), "carol's message on the primary");
        await waitFor(alice, pageShows("smoke: carol to both of bob's devices"), "carol's message on the linked device");
        console.log('browser smoke: a linked device received the first message sent to the account');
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
