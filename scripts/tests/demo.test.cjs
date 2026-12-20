const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const { pathToFileURL } = require('node:url');
const { runInNewContext } = require('node:vm');

const demo = new URL('../../demo/', pathToFileURL(__filename));
const html = readFileSync(new URL('index.html', demo), 'utf8');
const css = readFileSync(new URL('assets/styles.css', demo), 'utf8');
const app = readFileSync(new URL('assets/app.js', demo), 'utf8');
const fixtures = require('../../demo/data/demo-snapshots.json');

function attributes(tag) {
    return Object.fromEntries([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map(([, name, value]) => [name, value]));
}

async function startDemo(t) {
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.UTC(2030, 0, 1) });

    // Run the production script with just the browser interfaces these flows exercise.
    const nodes = [];
    let focused;
    class Element extends EventTarget {
        constructor(tag, attrs = {}) {
            super();
            this.tagName = tag;
            this.attrs = attrs;
            this.childNodes = [];
            this.style = {};
            this.textContent = '';
            const classes = new Set((attrs.class || '').split(/\s+/));
            this.classList = {
                add: (...names) => names.forEach((name) => classes.add(name)),
                remove: (...names) => names.forEach((name) => classes.delete(name)),
                contains: (name) => classes.has(name),
                toggle: (name, enabled) => enabled ? classes.add(name) : classes.delete(name)
            };
        }

        get firstChild() { return this.childNodes[0]; }
        get tabIndex() { return Number(this.getAttribute('tabindex') ?? 0); }
        set tabIndex(value) { this.setAttribute('tabindex', value); }
        appendChild(node) { this.childNodes.push(node); }
        removeChild(node) { this.childNodes.splice(this.childNodes.indexOf(node), 1); }
        getAttribute(name) { return this.attrs[name] ?? null; }
        setAttribute(name, value) { this.attrs[name] = String(value); }
        removeAttribute(name) { delete this.attrs[name]; }
        closest(tag) { return this.parent?.tagName === tag ? this.parent : null; }
        focus() { focused = this; }
        click() { this.dispatchEvent(new Event('click')); }
    }

    for (const match of html.matchAll(/<([a-z][\w-]*)\b[^>]*>/gi)) {
        const attrs = attributes(match[0]);
        if (attrs.id || attrs['data-role'] || attrs['data-count']) {
            nodes.push(new Element(match[1], attrs));
        }
    }

    function querySelectorAll(selector) {
        if (selector.startsWith('#')) {
            return nodes.filter((node) => node.getAttribute('id') === selector.slice(1));
        }
        if (selector.startsWith('.')) {
            return nodes.filter((node) => node.classList.contains(selector.slice(1)));
        }
        const [, name, value] = selector.match(/^\[([\w-]+)="([^"]+)"\]$/);
        return nodes.filter((node) => node.getAttribute(name) === value);
    }
    const querySelector = (selector) => querySelectorAll(selector)[0];
    const byRole = (role) => querySelector('[data-role="' + role + '"]');

    for (const [, heading, button] of html.matchAll(/(<th\b[^>]*>)\s*(<button\b[^>]*>)/g)) {
        const key = attributes(button)['data-sort-key'];
        nodes.find((node) => node.getAttribute('data-sort-key') === key).parent = new Element('th', attributes(heading));
    }

    for (const node of nodes) {
        node.querySelector = querySelector;
    }
    runInNewContext(app, {
        document: {
            readyState: 'complete',
            querySelector,
            querySelectorAll,
            createElement: (tag) => new Element(tag),
            createTextNode: (text) => Object.assign(new Element('#text'), { textContent: text })
        },
        window: {
            setTimeout,
            clearTimeout,
            requestAnimationFrame: (fn) => setTimeout(fn, 16),
            cancelAnimationFrame: clearTimeout
        },
        fetch: async (url) => {
            assert.equal(url, 'data/demo-snapshots.json');
            return { ok: true, json: async () => fixtures };
        },
        Date,
        DOMParser: class {
            parseFromString() { return { body: { firstChild: null } }; }
        }
    });
    await new Promise(setImmediate);
    assert.equal(byRole('load-state').getAttribute('hidden'), 'hidden');
    return { byRole, querySelector, querySelectorAll, focused: () => focused };
}

for (const roundTrip of [false, true]) {
    test('switching scenarios cancels the scan' + (roundTrip ? ' even after a 40 ms round trip' : ''), async (t) => {
        const { byRole, querySelectorAll } = await startDemo(t);
        const [exposed, hardened] = querySelectorAll('[data-role="scenario-btn"]');
        const scan = byRole('ls-run-scan');
        const snapshot = byRole('ls-last-snapshot');
        scan.click();
        assert.equal(scan.getAttribute('aria-disabled'), 'true');
        assert.ok(!scan.disabled, 'Keep the focused control in the tab order');
        t.mock.timers.tick(40);
        hardened.click();
        if (roundTrip) {
            t.mock.timers.tick(40);
            exposed.click();
        }
        assert.equal(scan.getAttribute('aria-disabled'), null);
        assert.equal(scan.getAttribute('aria-busy'), null);
        const before = snapshot.textContent;
        const indicator = byRole('kpi-overall-badge').textContent;
        t.mock.timers.tick(1000);
        assert.equal(snapshot.textContent, before);
        assert.equal(byRole('kpi-overall-badge').textContent, indicator);
        assert.doesNotMatch(byRole('ls-toast-title').textContent, /scan.*completed/i);
    });
}

test('a fresh scan completes after its own delay and preserves the fixture date', async (t) => {
    const { byRole, querySelectorAll } = await startDemo(t);
    const [exposed, hardened] = querySelectorAll('[data-role="scenario-btn"]');
    const scan = byRole('ls-run-scan');
    const snapshot = byRole('ls-last-snapshot').textContent;
    scan.click();
    t.mock.timers.tick(40);
    hardened.click();
    t.mock.timers.tick(40);
    exposed.click();
    scan.click();
    t.mock.timers.tick(700);
    assert.equal(scan.getAttribute('aria-disabled'), 'true');
    assert.ok(!scan.disabled, 'Keep the focused control in the tab order');
    assert.doesNotMatch(byRole('ls-toast-title').textContent, /scan.*completed/i);
    t.mock.timers.tick(80);
    assert.equal(scan.getAttribute('aria-disabled'), null);
    assert.match(byRole('ls-toast-title').textContent, /simulated scan completed/i);
    assert.match(byRole('ls-toast-detail').textContent, /snapshot unchanged/i);
    assert.equal(byRole('ls-last-snapshot').textContent, snapshot);
});

test('workspace tabs use a single tab stop and follow horizontal arrow, Home and End focus', async (t) => {
    const { focused, querySelector, querySelectorAll } = await startDemo(t);
    const tabs = querySelectorAll('[data-role="workspace-tab"]');
    function expectActive(selected) {
        for (const [i, tab] of tabs.entries()) {
            assert.equal(tab.tabIndex, i === selected ? 0 : -1);
            assert.equal(tab.getAttribute('aria-selected'), String(i === selected));
            const panel = querySelector('#' + tab.getAttribute('aria-controls'));
            assert.equal(panel.getAttribute('aria-labelledby'), tab.getAttribute('id'));
            assert.equal(panel.getAttribute('hidden') === null, i === selected);
        }
    }
    function press(index, key, selected) {
        const event = new Event('keydown', { cancelable: true });
        Object.defineProperty(event, 'key', { value: key });
        tabs[index].dispatchEvent(event);
        assert.equal(event.defaultPrevented, true);
        assert.equal(focused(), tabs[selected]);
        expectActive(selected);
    }
    expectActive(0);
    press(0, 'ArrowLeft', 2);
    press(2, 'ArrowRight', 0);
    press(0, 'ArrowRight', 1);
    press(1, 'Home', 0);
    press(0, 'End', 2);
    tabs[0].click();
    expectActive(0);
});

test('findings keep the advisory ID first, labeled cells, and a native details control', async (t) => {
    const { byRole, querySelectorAll } = await startDemo(t);
    const tbody = byRole('ls-findings-tbody');
    const rows = () => tbody.childNodes;
    const row = rows()[0];
    const [advisory, order, status, exposure, mitigation] = row.childNodes;
    assert.equal(advisory.firstChild.textContent, 'Advisory ID');
    assert.equal(advisory.childNodes[1].firstChild.firstChild.textContent, 'APSB26-146');
    assert.equal(order.firstChild.textContent, 'Patch Order');
    assert.equal(status.firstChild.textContent, 'Status');
    assert.ok(rows().some((item) => item.childNodes[2].childNodes[1].childNodes.some(
        (label) => label.textContent.includes('Patch status unverified')
    )));
    assert.equal(exposure.firstChild.textContent, 'Exposure');
    const durations = rows().map((item) => item.childNodes[3].childNodes[1].childNodes);
    assert.ok(durations.some((labels) => labels[0].textContent === 'Unknown'));
    assert.ok(durations.every((labels) => labels[1]?.textContent !== 'Not actively exposed'));
    const details = mitigation.childNodes[1].firstChild;
    assert.equal(details.tagName, 'details');
    assert.equal(details.firstChild.tagName, 'summary');

    const buttons = querySelectorAll('[data-role="ls-sort"]');
    const patchOrder = buttons.find((button) => button.getAttribute('data-sort-key') === 'seq');
    patchOrder.click();
    assert.equal(patchOrder.parent.getAttribute('aria-sort'), 'ascending');
    assert.equal(buttons.filter((button) => button.parent.getAttribute('aria-sort') !== null).length, 1);
    assert.equal(rows()[0].childNodes[0].childNodes[1].firstChild.firstChild.textContent, 'APSB26-73');
    patchOrder.click();
    assert.equal(patchOrder.parent.getAttribute('aria-sort'), 'descending');
    assert.equal(rows()[0].childNodes[0].childNodes[1].firstChild.firstChild.textContent, 'APSB26-153');

    querySelectorAll('[data-role="ls-filter"]').find((button) => button.getAttribute('data-filter') === 'third_party').click();
    assert.ok(rows().length > 0);
    assert.match(rows()[0].firstChild.childNodes[1].firstChild.firstChild.textContent, /^LSN-PKSA-/);
});

test('the demo has no external resource hints or CSS imports', () => {
    const loadingTags = [...html.matchAll(/<(?:link|script|img|iframe)\b[^>]*>/gi)];
    for (const [tag] of loadingTags) {
        const attrs = attributes(tag);
        if (attrs.rel === 'canonical') {
            continue;
        }
        assert.doesNotMatch(attrs.href || attrs.src || '', /^(?:https?:)?\/\//i);
    }
    assert.doesNotMatch(css, /@import|url\(\s*['"]?(?:https?:)?\/\//i);
});

test('active workspace tab text meets 4.5:1 contrast', () => {
    const [, rule] = css.match(/\.ls-tab-btn\.is-active\s*\{([^}]+)\}/);
    const [, background] = rule.match(/background:\s*#([\da-f]{6})/i);
    const [, foreground] = rule.match(/\bcolor:\s*#([\da-f]{6})/i);
    function luminance(hex) {
        const [r, g, b] = hex.match(/../g).map((pair) => {
            const channel = parseInt(pair, 16) / 255;
            return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }
    const [dark, light] = [luminance(background), luminance(foreground)].sort((a, b) => a - b);
    const ratio = (light + 0.05) / (dark + 0.05);
    assert.ok(ratio >= 4.5, 'Active tab contrast is ' + ratio.toFixed(2) + ':1');
});

test('the printable report carries the simulated-data scope in the document itself', async (t) => {
    const { byRole } = await startDemo(t);
    const report = byRole('executive-iframe').srcdoc;
    assert.match(report, /synthetic scenario/i);
    assert.match(report, /PCI-DSS certification/i);
});

test('copied briefs identify the synthetic scenario outside the demo', () => {
    for (const { exports, snapshot } of Object.values(fixtures.scenarios)) {
        const brief = JSON.parse(exports.brief_json);
        assert.match(brief.store_label, /synthetic scenario/i);
        assert.equal(brief.overall_status, snapshot.overall_status);
        assert.match(exports.brief_markdown, /synthetic scenario/i);
        assert.match(exports.brief_markdown, /PCI-DSS certification/i);
    }
});
