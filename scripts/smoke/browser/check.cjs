'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const net = require('node:net');
const { execFileSync } = require('node:child_process');
const { currentTotp } = require('./totp.cjs');

// Playwright debug output can include Admin links and form values.
delete process.env.DEBUG;
delete process.env.PWDEBUG;
const { chromium } = require('playwright');

const container = process.argv[2];
const mageOs = process.argv[3] === 'mage-os';
const host = '127.0.0.1';
const port = 18645;
const origin = `http://${host}:${port}`;
const adminPath = url => url.pathname.match(/^\/(?:index\.php\/)?admin_smoke(\/.*)$/)?.[1] ?? '';
const desktop = { width: 1440, height: 900 };
const mobile = { width: 390, height: 844 };
const errors = new Set();
let stage = 'container validation';

function docker(args, input) {
    return execFileSync('docker', args, {
        input, stdio: ['pipe', 'pipe', 'pipe'], timeout: 90000, encoding: 'utf8'
    }).trim();
}

function fixture(script, args = [], input) {
    docker(['exec', '-i', '-w', '/var/www/html', container, 'php', '-d', 'zend.exception_ignore_args=1',
        '/smoke/' + script, ...args], input);
}

async function startProxy() {
    const ip = docker(['inspect', '-f', '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}', container]);
    assert.equal(net.isIP(ip), 4);
    const server = net.createServer(client => {
        const upstream = net.connect(port, ip);
        client.on('error', () => upstream.destroy());
        upstream.on('error', () => client.destroy());
        // Let pipe() drain buffered static assets before closing either end.
        client.pipe(upstream).pipe(client);
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, resolve);
    });
    return server;
}

function monitor(page) {
    page.on('pageerror', error => {
        const category = ['TypeError', 'SyntaxError', 'ReferenceError', 'RangeError'].includes(error.name)
            ? error.name : 'JS';
        const source = /Kadvora_LockSonar|js\/dashboard\.js/i.test(error.stack || '')
            ? 'dashboard' : /requirejs|require\.js/i.test(error.stack || '') ? 'RequireJS' : 'Admin';
        const reason = ['Script error', 'Load timeout', 'is not defined', 'is not a function',
            'Cannot read properties', 'Failed to fetch', 'Mismatched anonymous define']
            .find(label => error.message.includes(label)) || 'uncaught';
        errors.add([stage, category, source, reason].join(' '));
    });
    page.on('console', message => {
        if (/Content Security Policy|CSP directive/i.test(message.text())) errors.add('CSP');
        if (message.type() === 'error' && message.location().url.startsWith(origin + '/')) {
            errors.add('local console');
        }
    });
    page.on('response', response => {
        if (response.status() >= 400 && response.url().startsWith(origin + '/')) errors.add('local HTTP');
    });
}

const control = (page, name) => page.locator(`[data-role="ls-${name}"]`);

async function verifyTotp(page, role, secret) {
    stage = role + ' TOTP challenge';
    const challenge = page.locator('#tfa-auth-container');
    const code = challenge.locator('#tfa_code');
    const system = page.locator('#menu-magento-backend-system');
    const googleAuth = /^\/tfa\/google\/auth(?:\/|$)/;
    await code.waitFor();
    assert.match(adminPath(new URL(page.url())), googleAuth);

    // Use Magento's startup URL (including its Admin URL key) in the password-only session.
    const startup = new URL(await page.evaluate(() => window.require('uiRegistry').get('tfa-auth').successUrl));
    const target = adminPath(startup);
    assert(startup.origin === origin && target && !target.startsWith('/tfa/'));
    await page.goto(startup.href, { waitUntil: 'domcontentloaded' });
    await code.waitFor();
    assert.match(adminPath(new URL(page.url())), googleAuth);
    assert.equal(await system.count(), 0);

    stage = role + ' TOTP verification';
    const confirm = challenge.getByRole('button', { name: 'Confirm', exact: true });
    await code.fill(await currentTotp(Buffer.from(secret, 'hex')));
    stage = role + ' TOTP submit';
    const [response] = await Promise.all([
        page.waitForResponse(response => {
            const url = new URL(response.url());
            return url.origin === origin && /^\/tfa\/google\/authpost(?:\/|$)/.test(adminPath(url))
                && response.request().method() === 'POST';
        }),
        confirm.click()
    ]);
    assert.equal(response.status(), 200);
    stage = role + ' TOTP protected destination';
    // The provider navigates immediately on success. A body read can race the new document.
    await system.waitFor();
    assert.equal(adminPath(new URL(page.url())), target);
    assert.equal(await code.count(), 0);
    console.log(role + ' TOTP challenge and Admin access passed');
}

async function openAdmin(browser, role, username, { password, secret }) {
    stage = role + ' login';
    const context = await browser.newContext({ viewport: desktop, serviceWorkers: 'block' });
    context.on('page', monitor);
    await context.route('**/*', route => new URL(route.request().url()).origin === origin
        ? route.continue() : route.abort());
    const page = await context.newPage();
    await page.goto(origin + '/admin_smoke/', { waitUntil: 'domcontentloaded' });
    await page.locator('input[name="login[username]"]').fill(username);
    const field = page.locator('input[type=password]');
    await field.fill(password);
    await field.press('Enter');
    await verifyTotp(page, role, secret);

    stage = role + ' System navigation';
    const system = page.locator('#menu-magento-backend-system');
    await page.locator('.admin__menu-overlay').waitFor({ state: 'attached' });
    // Magento can ask for telemetry consent asynchronously on the first login.
    const decline = page.locator('aside.admin-usage-notification._show button.action-secondary');
    await decline.waitFor({ timeout: 2500 }).catch(error => {
        if (error.name !== 'TimeoutError') throw error;
    });
    if (await decline.isVisible()) {
        await decline.click();
        await decline.waitFor({ state: 'hidden' });
    }
    stage = role + ' open System';
    const close = page.locator('aside._show button.action-close:visible').first();
    if (await close.isVisible()) await close.click();
    await system.locator(':scope > a').click();
    stage = role + ' Security menu';
    await system.getByText('Security', { exact: true }).first().waitFor();
    assert.equal(await system.getByText('LockSonar Settings', { exact: true }).count(), 0);
    stage = role + ' LockSonar page';
    await system.locator('a').filter({ hasText: /^\s*LockSonar\s*$/ }).click();
    await page.locator('.locksonar-dashboard').waitFor();
    // The native details element works before Magento initializes its AJAX handlers.
    stage = role + ' dashboard initialization';
    await page.waitForFunction(() => window.require?.defined?.('Kadvora_LockSonar/js/dashboard')
        && !document.querySelector('.locksonar-dashboard').hasAttribute('data-mage-init'));

    stage = role + ' controls';
    assert.equal(await page.locator('.ls-topbar-actions a').count(), 0);
    const scan = control(page, 'run-scan');
    assert.equal(await scan.count(), Number(role === 'operator'));
    if (role === 'operator') assert(await scan.isVisible());
    for (const button of [control(page, 'copy-brief-md'), control(page, 'copy-brief-json'),
        page.locator('.ls-export-actions a')]) {
        assert.equal(await button.count(), Number(role === 'reporter'));
        if (role === 'reporter') assert(await button.isVisible());
    }
    await compare(page, false);
    console.log(role + ' controls and comparison passed');
    return page;
}

async function compare(page, restored) {
    stage = restored ? 'restored comparison' : 'pending comparison';
    const toggle = control(page, 'comparison-toggle');
    if (mageOs) {
        assert.equal(await toggle.count(), 0);
        const dashboard = await page.locator('.locksonar-dashboard').innerText();
        assert(dashboard.includes('Comparison unavailable') && !dashboard.includes('PROTECTED'));
        return;
    }
    await toggle.press('Enter');
    const list = page.locator('.ls-change-list');
    await list.waitFor();
    assert.equal(await list.locator('li').count(), 1);
    const text = await list.innerText();
    assert(text.includes('LOCAL-1') && text.includes('Not checked'));
    assert(restored ? /Current\s+ACTIVE_EXPOSURE/.test(text) : /Current\s+Not checked/.test(text));
    assert((await page.locator('.ls-change-note').innerText()).includes('the change could not be verified'));
    for (const size of [mobile, desktop]) {
        await page.setViewportSize(size);
        // The Magento shell has its own minimum width. Check the module inside it.
        assert(await page.locator('.ls-changes').evaluate(panel => {
            const cells = panel.querySelectorAll('.ls-change-totals > div, .ls-change-list li > div');
            return panel.scrollWidth <= panel.clientWidth && [...cells].every(cell =>
                cell.clientWidth > 0 && cell.scrollWidth <= cell.clientWidth + 1
            );
        }));
    }
}

function endpoint(page, method) {
    return page.waitForResponse(response => response.request().method() === method
        && response.request().resourceType() === 'xhr'
        && new URL(response.url()).origin === origin, { timeout: 60000 });
}

async function exportsCheck(page) {
    await page.bringToFront();
    await page.context().grantPermissions(['clipboard-write'], { origin });
    for (const format of ['md', 'json']) {
        stage = 'brief ' + format;
        const button = control(page, 'copy-brief-' + format);
        const [response] = await Promise.all([endpoint(page, 'GET'), button.click()]);
        stage = 'brief response ' + format;
        assert.equal(response.status(), 200);
        const body = await response.text();
        if (mageOs) {
            assert(body.includes('Comparison unavailable'));
            if (format === 'json') {
                assert.equal(JSON.parse(body).comparison, null);
                assert.equal(JSON.parse(body).coverage.status, 'partial');
            }
        } else if (format === 'json') {
            const rows = JSON.parse(body).comparison.rows;
            assert(rows.some(row => row.id === 'LOCAL-1' && row.change === 'not_checked'));
        } else {
            assert(body.includes('LOCAL-1') && body.includes('the change could not be verified'));
        }
        stage = 'clipboard ' + format;
        await button.filter({ hasText: 'Copied' }).waitFor();
    }
    stage = 'executive report';
    const [report] = await Promise.all([
        page.context().waitForEvent('page'), page.locator('.ls-export-actions a').click()
    ]);
    await report.locator('.report-shell').waitFor();
    const text = await report.locator('body').innerText();
    assert(mageOs ? text.includes('Comparison unavailable') : text.includes('1 not checked') && text.includes('the change could not be verified'));
    for (const size of [desktop, mobile]) {
        await report.setViewportSize(size);
        assert(await report.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    console.log('Markdown, JSON and HTML exports passed');
}

async function checkFailure(page) {
    stage = 'isolated scan';
    const scan = control(page, 'run-scan');
    const [response] = await Promise.all([endpoint(page, 'POST'), scan.click()]);
    stage = 'scan response';
    assert.equal(response.status(), 200);
    const result = await response.json();
    assert(result.success && result.failed_attempt_at && result.retained_status);
    await control(page, 'toast-title').filter({ hasText: 'Feed refresh failed' }).waitFor();
    for (const reload of [false, true]) {
        if (reload) {
            stage = 'persisted failure';
            await page.reload();
        }
        const label = await control(page, 'last-snapshot').innerText();
        assert(label.includes('Failed attempt') && label.includes('Previous assessment'));
        assert.equal(await control(page, 'comparison-toggle').count(), 0);
        assert(!(await page.locator('.locksonar-dashboard').innerText()).includes('PROTECTED'));
        assert(await scan.isEnabled());
    }
    console.log('Failed refresh and retained assessment passed');
}

async function main() {
    assert.match(container, /^ls-browser-[a-z0-9-]+$/);
    stage = 'loopback proxy';
    const proxy = await startProxy();
    let browser;
    try {
        stage = 'synthetic roles';
        const prefix = Array.from({ length: 5 }, () => String.fromCharCode(97 + crypto.randomInt(26))).join('');
        const credentials = Object.fromEntries(['viewer', 'reporter', 'operator'].map(role => [role, {
            password: 'Q9!r' + crypto.randomBytes(16).toString('hex'),
            secret: crypto.randomBytes(20).toString('hex')
        }]));
        fixture('browser/roles.php', [prefix], JSON.stringify(credentials));
        stage = 'Chromium';
        browser = await chromium.launch({
            executablePath: process.env.CHROMIUM_PATH || undefined,
            args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE 127.0.0.1']
        });
        const login = role => openAdmin(browser, role, prefix + role, credentials[role]);
        const viewer = await login('viewer');
        const reporter = await login('reporter');
        await exportsCheck(reporter);
        await reporter.context().close();
        const operator = await login('operator');
        await checkFailure(operator);
        await operator.context().close();

        stage = 'recovery';
        fixture('persisted.php', ['restored']);
        await viewer.reload();
        assert(!(await control(viewer, 'last-snapshot').innerText()).includes('Failed attempt'));
        await compare(viewer, true);
        const finding = await control(viewer, 'finding-row').innerText();
        assert(finding.includes('LOCAL-1') && finding.includes('Duration unknown'));
        const notice = await viewer.locator('.locksonar-dashboard .ls-alert-banner').innerText();
        assert(notice.includes('A scan was interrupted or the evidence changed.'));
        assert(notice.includes('we cannot count consecutive days'));
        console.log('Viewer recovery passed');

        if (mageOs) {
            assert.equal(errors.size, 0);
            console.log('Mage-OS partial coverage and unavailable comparison passed');
            return;
        }
        stage = 'oversized comparison';
        fixture('persisted.php', ['oversize']);
        await viewer.reload({ timeout: 60000 });
        assert.equal(await control(viewer, 'finding-row').count(), 1000);
        assert((await viewer.locator('.locksonar-dashboard').innerText()).includes('128 KiB'));
        assert.equal(await control(viewer, 'comparison-toggle').count(), 0);
        console.log('1000 findings and 128 KiB notice passed');
        stage = 'size notice expiry';
        fixture('persisted.php', ['oversize-expired']);
        await viewer.reload({ timeout: 60000 });
        assert.equal(await control(viewer, 'finding-row').count(), 1000);
        const dashboard = await viewer.locator('.locksonar-dashboard').innerText();
        assert(!dashboard.includes('128 KiB') && dashboard.includes('within 30 days'));
        console.log('Size notice expiry passed');
        stage = 'browser checks';
        assert.equal(errors.size, 0);
    } finally {
        try {
            if (browser) await browser.close();
        } finally {
            proxy.close();
        }
    }
}

// Neither Playwright call logs nor Docker exceptions are safe to print.
main().catch(error => {
    const category = ['AssertionError', 'TimeoutError', 'TypeError'].includes(error.name)
        ? error.name : 'Error';
    console.error('Browser smoke failed during ' + stage + ' (' + category + ')');
    if (errors.size) console.error('Browser diagnostics ' + [...errors].join(', '));
    process.exitCode = 1;
});
