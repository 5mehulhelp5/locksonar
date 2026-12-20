(function () {
    'use strict';

    var SEVERITY_WEIGHT = {
        CRITICAL: 1,
        HIGH: 2,
        IMPORTANT: 3,
        MODERATE: 4,
        MEDIUM: 4,
        LOW: 5
    };

    var state = {
        data: null,
        scenarioKey: 'exposed',
        activeTab: 'dashboard',
        filter: 'all',
        search: '',
        sortKey: 'priority',
        sortDir: 'desc',
        sortLabel: 'Risk Priority',
        alertChannel: 'telegram',
        alertProfile: 'technical',
        scanTimer: null,
        openDetails: {}
    };

    var toastTimers = {
        hide: null,
        finish: null,
        frame: null,
        remainingMs: 0,
        startedAt: 0,
        activeDuration: 0
    };

    function qs(selector, root) {
        return (root || document).querySelector(selector);
    }

    function qsa(selector, root) {
        return Array.prototype.slice.call((root || document).querySelectorAll(selector));
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (typeof text === 'string') {
            node.textContent = text;
        }
        return node;
    }

    function clearNode(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function formatUtcDateTime(isoString) {
        if (!isoString) {
            return 'n/a';
        }
        var d = new Date(isoString);
        if (isNaN(d.getTime())) {
            return String(isoString);
        }
        var pad = function (n) { return n < 10 ? '0' + n : String(n); };
        return d.getUTCFullYear() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) +
            ' ' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' UTC';
    }

    function formatDistribution(dist) {
        var map = {
            'magento-open-source': 'Magento Open Source',
            'adobe-commerce': 'Adobe Commerce',
            'mage-os': 'Mage-OS'
        };
        return map[dist] || dist || 'Magento';
    }

    function getStatusMeta(overall) {
        if (overall === 'PROTECTED') {
            return { label: 'PROTECTED', tone: 'pass' };
        }
        if (overall === 'CRITICAL_EXPOSURE') {
            return { label: 'CRITICAL EXPOSURE', tone: 'fail' };
        }
        return { label: 'MAINTENANCE NEEDED', tone: 'warn' };
    }

    function severityTone(sev) {
        var s = String(sev || '').toUpperCase();
        if (s === 'CRITICAL') {
            return 'fail';
        }
        if (s === 'HIGH' || s === 'IMPORTANT') {
            return 'warn';
        }
        if (s === 'MODERATE' || s === 'MEDIUM') {
            return 'info';
        }
        return 'neutral';
    }

    function isThirdParty(finding) {
        return finding.target_type === 'third_party' || Boolean(finding.composer_package);
    }

    function computePriorityRank(finding) {
        var activeWeight = finding.status === 'ACTIVE_EXPOSURE' ? 0 : 10000;
        var exploitedWeight = (finding.actively_exploited || finding.cisa_kev) ? 0 : 1000;
        var sevWeight = (SEVERITY_WEIGHT[String(finding.severity || '').toUpperCase()] || 6) * 100;
        var cvssWeight = Math.max(0, Math.round((10 - (typeof finding.cvss_score === 'number' ? finding.cvss_score : 0)) * 10));
        var seq = typeof finding.sequence_order === 'number' && finding.sequence_order > 0 ? finding.sequence_order : 99;
        return activeWeight + exploitedWeight + sevWeight + cvssWeight + (seq / 1000);
    }

    function statusRank(finding) {
        if (finding.status === 'ACTIVE_EXPOSURE') {
            return (finding.actively_exploited || finding.cisa_kev) ? 1 : 2;
        }
        return 3;
    }

    function computeKpi(snapshot) {
        var findings = snapshot.findings || [];
        var posture = snapshot.posture_results || [];
        var active = 0;
        var critical = 0;
        var exploited = 0;
        var criticalOrExploited = 0;
        var mitigated = 0;
        var core = 0;
        var thirdParty = 0;

        findings.forEach(function (f) {
            if (isThirdParty(f)) {
                thirdParty += 1;
            } else {
                core += 1;
            }
            if (f.status === 'ACTIVE_EXPOSURE') {
                active += 1;
                if (f.severity === 'CRITICAL') {
                    critical += 1;
                }
                if (f.actively_exploited || f.cisa_kev) {
                    exploited += 1;
                }
                if (f.severity === 'CRITICAL' || f.actively_exploited || f.cisa_kev) {
                    criticalOrExploited += 1;
                }
            } else if (f.status === 'MITIGATED_BY_DISABLED_MODULE') {
                mitigated += 1;
            }
        });

        var pPass = 0;
        var pWarn = 0;
        var pFail = 0;
        posture.forEach(function (p) {
            if (p.status === 'PASS') {
                pPass += 1;
            } else if (p.status === 'FAIL') {
                pFail += 1;
            } else {
                pWarn += 1;
            }
        });

        return {
            overall: getStatusMeta(snapshot.overall_status),
            total: findings.length,
            active: active,
            critical: critical,
            exploited: exploited,
            criticalOrExploited: criticalOrExploited,
            mitigated: mitigated,
            core: core,
            thirdParty: thirdParty,
            posturePass: pPass,
            postureWarn: pWarn,
            postureFail: pFail,
            postureTotal: posture.length
        };
    }

    function currentScenario() {
        return state.data.scenarios[state.scenarioKey];
    }

    /* Toast Engine */
    function clearToastTimers() {
        if (toastTimers.hide !== null) {
            window.clearTimeout(toastTimers.hide);
            toastTimers.hide = null;
        }
        if (toastTimers.finish !== null) {
            window.clearTimeout(toastTimers.finish);
            toastTimers.finish = null;
        }
        if (toastTimers.frame !== null) {
            window.cancelAnimationFrame(toastTimers.frame);
            toastTimers.frame = null;
        }
    }

    function dismissToast() {
        var toast = qs('[data-role="ls-toast"]');
        clearToastTimers();
        if (!toast) {
            return;
        }
        toast.classList.remove('is-visible');
        toastTimers.finish = window.setTimeout(function () {
            toastTimers.finish = null;
            toast.setAttribute('hidden', 'hidden');
            toast.classList.remove('ls-toast-pass', 'ls-toast-warn', 'ls-toast-fail', 'ls-toast-info', 'is-paused');
        }, 220);
    }

    function startToastCountdown(ms) {
        if (ms <= 0) {
            return;
        }
        toastTimers.remainingMs = ms;
        toastTimers.startedAt = Date.now();
        toastTimers.hide = window.setTimeout(dismissToast, ms);
    }

    function showToast(title, detail, tone, durationMs) {
        var toast = qs('[data-role="ls-toast"]');
        var titleEl = qs('[data-role="ls-toast-title"]');
        var detailEl = qs('[data-role="ls-toast-detail"]');
        var progressEl = qs('[data-role="ls-toast-progress"]');
        if (!toast || !titleEl || !detailEl || !progressEl) {
            return;
        }

        clearToastTimers();
        var ms = typeof durationMs === 'number' ? durationMs : 5500;
        toastTimers.activeDuration = ms;

        toast.classList.remove('ls-toast-pass', 'ls-toast-warn', 'ls-toast-fail', 'ls-toast-info', 'is-visible', 'is-paused');
        toast.classList.add('ls-toast-' + (tone || 'info'));
        titleEl.textContent = title || '';
        detailEl.textContent = detail || '';
        if (detail) {
            detailEl.removeAttribute('hidden');
        } else {
            detailEl.setAttribute('hidden', 'hidden');
        }

        progressEl.style.animation = 'none';
        toast.removeAttribute('hidden');
        void progressEl.offsetWidth;
        if (ms > 0) {
            progressEl.style.animation = 'ls-toast-countdown ' + ms + 'ms linear forwards';
        }

        toastTimers.frame = window.requestAnimationFrame(function () {
            toastTimers.frame = null;
            toast.classList.add('is-visible');
        });
        startToastCountdown(ms);
    }

    /* Safe Clipboard Copy */
    function copyText(text) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            return navigator.clipboard.writeText(text);
        }
        return new Promise(function (resolve, reject) {
            var ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', 'readonly');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            try {
                var ok = document.execCommand('copy');
                document.body.removeChild(ta);
                if (ok) {
                    resolve();
                } else {
                    reject(new Error('Clipboard copy failed'));
                }
            } catch (err) {
                document.body.removeChild(ta);
                reject(err);
            }
        });
    }

    function flashCopiedButton(btn) {
        if (!btn) {
            return;
        }
        var original = btn.getAttribute('data-original-label') || btn.textContent;
        btn.setAttribute('data-original-label', original);
        btn.classList.add('is-copied');
        btn.textContent = 'Copied to Clipboard';
        window.setTimeout(function () {
            btn.classList.remove('is-copied');
            btn.textContent = original;
        }, 1800);
    }

    /* Render Topbar & KPIs */
    function renderHeaderAndKpis() {
        var scenario = currentScenario();
        var snap = scenario.snapshot;
        var kpi = computeKpi(snap);
        var env = snap.environment;
        var feed = snap.feed;

        qs('[data-role="store-label"]').textContent = scenario.store_label;
        qs('[data-role="ls-last-snapshot"]').textContent = 'Demo snapshot: ' + formatUtcDateTime(snap.scanned_at);

        // KPI 1: Global Security State
        var kpiGlobal = qs('[data-role="kpi-global-card"]');
        kpiGlobal.className = 'ls-kpi-card ls-kpi-tone-' + kpi.overall.tone;
        var overallBadge = qs('[data-role="kpi-overall-badge"]');
        overallBadge.className = 'ls-badge ls-badge-' + kpi.overall.tone;
        overallBadge.textContent = kpi.overall.label;
        qs('[data-role="kpi-active-count"]').textContent = String(kpi.active);

        var globalMeta = qs('[data-role="kpi-global-meta"]');
        clearNode(globalMeta);
        [
            kpi.critical + ' critical',
            '·',
            kpi.exploited + ' exploited / KEV',
            '·',
            kpi.mitigated + ' mitigated'
        ].forEach(function (txt) {
            globalMeta.appendChild(el('span', '', txt));
        });

        // KPI 2: Detected Environment
        qs('[data-role="kpi-php-badge"]').textContent = 'PHP ' + (env.php_version || '8.4');
        var envTitle = qs('[data-role="kpi-env-title"]');
        clearNode(envTitle);
        envTitle.appendChild(document.createTextNode(formatDistribution(env.distribution) + ' '));
        envTitle.appendChild(el('strong', '', env.base_version || 'unknown'));

        var envMeta = qs('[data-role="kpi-env-meta"]');
        clearNode(envMeta);
        envMeta.appendChild(el('span', '', 'Branch ' + (env.branch || 'unknown')));
        if (Array.isArray(env.patch_tools) && env.patch_tools.length > 0) {
            envMeta.appendChild(el('span', '', '·'));
            envMeta.appendChild(el('span', '', env.patch_tools.join(', ')));
        }

        // KPI 3: Threat Intelligence & Ed25519 Proof
        var sigBadge = qs('[data-role="kpi-sig-badge"]');
        sigBadge.className = 'ls-badge ' + (feed.signature_valid ? 'ls-badge-pass' : 'ls-badge-fail');
        sigBadge.textContent = feed.signature_valid ? 'VALID' : 'INVALID';

        var freshBadge = qs('[data-role="kpi-fresh-badge"]');
        freshBadge.className = 'ls-badge ' + (feed.is_stale ? 'ls-badge-warn' : 'ls-badge-info');
        freshBadge.textContent = feed.is_stale ? 'STALE' : 'FRESH';

        var feedTitle = qs('[data-role="kpi-feed-title"]');
        clearNode(feedTitle);
        feedTitle.appendChild(document.createTextNode((feed.feed_id || 'locksonar-community-v1') + ' '));
        feedTitle.appendChild(el('span', 'ls-mono', '#' + String(feed.sequence_number || 0)));

        var pubHex = (state.data.meta && state.data.meta.ed25519_public_key_hex) || '';
        var shortKey = pubHex.length > 16 ? pubHex.slice(0, 8) + '…' + pubHex.slice(-8) : pubHex;
        var feedMeta = qs('[data-role="kpi-feed-meta"]');
        clearNode(feedMeta);
        feedMeta.appendChild(el('span', '', 'Key '));
        feedMeta.appendChild(el('span', 'ls-mono', shortKey));
        var feedUrl = state.data.meta && typeof state.data.meta.feed_url === 'string' ? state.data.meta.feed_url : '';
        if (/^https:\/\//i.test(feedUrl)) {
            feedMeta.appendChild(el('span', '', '·'));
            var feedLink = el('a', '', 'Inspect live feed');
            feedLink.href = feedUrl;
            feedLink.target = '_blank';
            feedLink.rel = 'noopener noreferrer';
            feedMeta.appendChild(feedLink);
        }

        // KPI 4: Posture & Scan
        var pciTone = kpi.postureFail > 0 ? 'fail' : (kpi.postureWarn > 0 ? 'warn' : 'pass');
        var pciBadge = qs('[data-role="kpi-pci-badge"]');
        pciBadge.className = 'ls-badge ls-badge-' + pciTone;
        pciBadge.textContent = 'PCI ' + kpi.posturePass + '/' + kpi.postureTotal;

        qs('[data-role="kpi-pci-count"]').textContent = kpi.posturePass + ' / ' + kpi.postureTotal;
        var attention = kpi.postureFail + kpi.postureWarn;
        qs('[data-role="kpi-pci-unit"]').textContent = attention > 0
            ? attention + ' need attention'
            : 'Posture controls passed';

        // Filter counts
        var countMap = {
            all: kpi.total,
            active: kpi.active,
            critical: kpi.criticalOrExploited,
            core: kpi.core,
            third_party: kpi.thirdParty,
            mitigated: kpi.mitigated
        };
        Object.keys(countMap).forEach(function (k) {
            var node = qs('[data-count="' + k + '"]');
            if (node) {
                node.textContent = String(countMap[k]);
            }
        });

        qs('[data-role="posture-count-pill"]').textContent = kpi.posturePass + '/' + kpi.postureTotal + ' passed';
    }

    function matchesFilter(finding) {
        if (state.filter === 'active') {
            return finding.status === 'ACTIVE_EXPOSURE';
        }
        if (state.filter === 'critical') {
            return finding.status === 'ACTIVE_EXPOSURE' && (
                finding.severity === 'CRITICAL' || finding.actively_exploited || finding.cisa_kev
            );
        }
        if (state.filter === 'core') {
            return !isThirdParty(finding);
        }
        if (state.filter === 'third_party') {
            return isThirdParty(finding);
        }
        if (state.filter === 'mitigated') {
            return finding.status === 'MITIGATED_BY_DISABLED_MODULE';
        }
        return true;
    }

    function matchesSearch(finding) {
        var q = state.search.trim().toLowerCase();
        if (!q) {
            return true;
        }
        var haystack = [
            finding.id,
            finding.advisory_id,
            finding.title,
            finding.severity,
            finding.composer_package,
            (finding.cves || []).join(' '),
            (finding.affected_modules || []).join(' ')
        ].filter(Boolean).join(' ').toLowerCase();
        return haystack.indexOf(q) !== -1;
    }

    function compareFindings(a, b) {
        var mult = state.sortDir === 'asc' ? 1 : -1;
        var diff = 0;

        if (state.sortKey === 'priority') {
            var ra = computePriorityRank(a);
            var rb = computePriorityRank(b);
            diff = state.sortDir === 'desc' ? (ra - rb) : (rb - ra);
        } else if (state.sortKey === 'seq') {
            var sa = (typeof a.sequence_order === 'number' && a.sequence_order > 0) ? a.sequence_order : 9999;
            var sb = (typeof b.sequence_order === 'number' && b.sequence_order > 0) ? b.sequence_order : 9999;
            if (sa === 9999 && sb !== 9999) { return 1; }
            if (sb === 9999 && sa !== 9999) { return -1; }
            diff = (sa - sb) * mult;
        } else if (state.sortKey === 'status') {
            diff = (statusRank(a) - statusRank(b)) * mult;
        } else if (state.sortKey === 'exposure') {
            var ea = typeof a.exposure_days === 'number' ? a.exposure_days : -1;
            var eb = typeof b.exposure_days === 'number' ? b.exposure_days : -1;
            if (ea < 0 && eb >= 0) { return 1; }
            if (eb < 0 && ea >= 0) { return -1; }
            diff = (ea - eb) * mult;
        }

        if (diff !== 0) {
            return diff;
        }
        return computePriorityRank(a) - computePriorityRank(b);
    }

    function buildDetailsAccordion(finding) {
        var details = document.createElement('details');
        details.className = 'ls-details';
        if (state.openDetails[finding.id]) {
            details.setAttribute('open', 'open');
        }
        details.addEventListener('toggle', function () {
            if (!details.isConnected) {
                return;
            }
            if (details.open) {
                state.openDetails[finding.id] = true;
            } else {
                delete state.openDetails[finding.id];
            }
        });

        var mitCount = Array.isArray(finding.mitigations) ? finding.mitigations.length : 0;
        var summary = el('summary', '', 'Inspect Mitigation & Guidance (' + mitCount + ' layer' + (mitCount === 1 ? '' : 's') + ')');
        details.appendChild(summary);

        var body = el('div', 'ls-details-body');

        if (mitCount > 0) {
            var mitGroup = el('div', 'ls-detail-group');
            mitGroup.appendChild(el('strong', '', 'Layered Defense Mitigations'));
            var ul = el('ul', 'ls-detail-list');
            finding.mitigations.forEach(function (m) {
                var li = document.createElement('li');
                var layerTag = el('span', 'ls-mono', '[' + String(m.layer || 'defense') + '] ');
                li.appendChild(layerTag);
                li.appendChild(document.createTextNode(String(m.description || '')));
                ul.appendChild(li);
            });
            mitGroup.appendChild(ul);
            body.appendChild(mitGroup);
        }

        if (Array.isArray(finding.ineffective_workarounds) && finding.ineffective_workarounds.length > 0) {
            var warnBox = el('div', 'ls-detail-warn');
            var warnTitle = el('strong', '', 'Ineffective Workarounds (Do Not Rely On)');
            warnTitle.style.display = 'block';
            warnTitle.style.marginBottom = '4px';
            warnTitle.style.fontSize = '11px';
            warnTitle.style.textTransform = 'uppercase';
            warnBox.appendChild(warnTitle);
            var wUl = el('ul', 'ls-detail-list');
            finding.ineffective_workarounds.forEach(function (w) {
                wUl.appendChild(el('li', '', String(w)));
            });
            warnBox.appendChild(wUl);
            body.appendChild(warnBox);
        }

        if (finding.post_patch_hygiene && Array.isArray(finding.post_patch_hygiene.steps) && finding.post_patch_hygiene.steps.length > 0) {
            var hygGroup = el('div', 'ls-detail-group');
            hygGroup.appendChild(el('strong', '', 'Post-Incident Hygiene'));
            var hUl = el('ul', 'ls-detail-list');
            finding.post_patch_hygiene.steps.forEach(function (s) {
                hUl.appendChild(el('li', '', String(s)));
            });
            hygGroup.appendChild(hUl);
            body.appendChild(hygGroup);
        }

        if (Array.isArray(finding.prerequisites) && finding.prerequisites.length > 0) {
            var preGroup = el('div', 'ls-detail-group');
            preGroup.appendChild(el('strong', '', 'Patch Prerequisites'));
            preGroup.appendChild(el('span', 'ls-mono', finding.prerequisites.join(', ')));
            body.appendChild(preGroup);
        }

        if (Array.isArray(finding.official_urls) && finding.official_urls.length > 0) {
            var linksGroup = el('div', 'ls-detail-group');
            linksGroup.appendChild(el('strong', '', 'Official References'));
            var linkRow = el('div', 'ls-detail-links');
            finding.official_urls.forEach(function (url, idx) {
                if (typeof url === 'string' && /^https:\/\//i.test(url)) {
                    var a = el('a', '', idx === 0 ? 'Vendor Advisory' : 'Reference #' + (idx + 1));
                    a.href = url;
                    a.target = '_blank';
                    a.rel = 'noopener noreferrer';
                    linkRow.appendChild(a);
                }
            });
            if (linkRow.childNodes.length > 0) {
                linksGroup.appendChild(linkRow);
                body.appendChild(linksGroup);
            }
        }

        details.appendChild(body);
        return details;
    }

    function appendFindingCell(row, label, content) {
        var cell = el('td', 'ls-finding-cell');
        cell.setAttribute('role', 'cell');
        var mobileLabel = el('span', 'ls-cell-label', label);
        mobileLabel.setAttribute('aria-hidden', 'true');
        cell.appendChild(mobileLabel);
        cell.appendChild(content);
        row.appendChild(cell);
    }

    function renderFindingsTable() {
        var snap = currentScenario().snapshot;
        var allFindings = snap.findings || [];
        var activeCount = allFindings.filter(function (f) { return f.status === 'ACTIVE_EXPOSURE'; }).length;

        var protectedBox = qs('[data-role="protected-empty-box"]');
        if (activeCount === 0) {
            protectedBox.removeAttribute('hidden');
        } else {
            protectedBox.setAttribute('hidden', 'hidden');
        }

        var filtered = allFindings.filter(function (f) {
            return matchesFilter(f) && matchesSearch(f);
        });
        filtered.sort(compareFindings);

        var countPill = qs('[data-role="ls-findings-count"]');
        if (filtered.length === allFindings.length) {
            countPill.textContent = allFindings.length + ' finding' + (allFindings.length === 1 ? '' : 's');
        } else {
            countPill.textContent = filtered.length + ' of ' + allFindings.length + ' findings';
        }

        var tbody = qs('[data-role="ls-findings-tbody"]');
        clearNode(tbody);

        if (filtered.length === 0) {
            var emptyTr = document.createElement('tr');
            var emptyTd = el('td', 'ls-no-matches-cell');
            emptyTr.setAttribute('role', 'row');
            emptyTd.setAttribute('role', 'cell');
            emptyTd.setAttribute('colspan', '5');
            emptyTd.appendChild(el('p', '', 'No findings match the current filter or search query.'));
            var resetBtn = el('button', 'ls-btn ls-btn-secondary', 'Reset Filters & Search');
            resetBtn.type = 'button';
            resetBtn.addEventListener('click', function () {
                state.filter = 'all';
                state.search = '';
                qs('[data-role="ls-search"]').value = '';
                updateFilterButtons();
                updateSearchClear();
                renderFindingsTable();
                qs('[data-role="ls-search"]').focus();
            });
            emptyTd.appendChild(resetBtn);
            emptyTr.appendChild(emptyTd);
            tbody.appendChild(emptyTr);
            return;
        }

        filtered.forEach(function (f) {
            var tr = document.createElement('tr');
            tr.setAttribute('role', 'row');
            if (f.status === 'MITIGATED_BY_DISABLED_MODULE') {
                tr.className = 'ls-row-mitigated';
            } else if (f.severity === 'CRITICAL' || f.actively_exploited) {
                tr.className = 'ls-row-critical';
            }

            // Advisory & Severity
            var advisory = el('div', 'ls-cell-value');
            var head = el('div', 'ls-adv-head');
            head.appendChild(el('span', 'ls-adv-id', f.advisory_id || f.id));
            head.appendChild(el('span', 'ls-badge ls-badge-' + severityTone(f.severity), String(f.severity || 'INFO')));
            if (typeof f.cvss_score === 'number' && f.cvss_score > 0) {
                head.appendChild(el('span', 'ls-badge ls-badge-neutral', 'CVSS ' + f.cvss_score.toFixed(1)));
            }
            if (f.vendor_priority) {
                head.appendChild(el('span', 'ls-badge ls-badge-info', String(f.vendor_priority)));
            }
            advisory.appendChild(head);
            advisory.appendChild(el('p', 'ls-adv-title', f.title || 'Security Advisory'));

            var meta = el('div', 'ls-adv-meta');
            if (Array.isArray(f.cves) && f.cves.length > 0) {
                var cveSpan = document.createElement('span');
                cveSpan.appendChild(document.createTextNode('CVEs: '));
                cveSpan.appendChild(el('code', '', f.cves.join(', ')));
                meta.appendChild(cveSpan);
            }
            if (f.composer_package) {
                var pkgSpan = document.createElement('span');
                pkgSpan.appendChild(document.createTextNode('Package: '));
                var pkgText = f.composer_package;
                if (f.installed_version) {
                    pkgText += ' ' + f.installed_version;
                    if (f.fixed_version) {
                        pkgText += ' -> ' + f.fixed_version;
                    }
                }
                pkgSpan.appendChild(el('code', '', pkgText));
                meta.appendChild(pkgSpan);
            } else if (Array.isArray(f.affected_modules) && f.affected_modules.length > 0) {
                var modSpan = document.createElement('span');
                modSpan.appendChild(document.createTextNode('Modules: '));
                modSpan.appendChild(el('code', '', f.affected_modules.join(', ')));
                meta.appendChild(modSpan);
            }
            advisory.appendChild(meta);
            appendFindingCell(tr, 'Advisory ID', advisory);

            var order = el('div', 'ls-cell-value');
            var hasSeq = typeof f.sequence_order === 'number' && f.sequence_order > 0;
            order.appendChild(el('span', hasSeq ? 'ls-order-pill' : 'ls-order-pill ls-order-pill-tp', hasSeq ? '#' + f.sequence_order : '3rd'));
            order.appendChild(el('span', 'ls-order-sub', isThirdParty(f) ? 'Third-party' : 'Core chain'));
            appendFindingCell(tr, 'Patch Order', order);

            // Col 3: Status & Risk Signal
            var stStack = el('div', 'ls-cell-value ls-status-stack');
            if (f.status === 'MITIGATED_BY_DISABLED_MODULE') {
                stStack.appendChild(el('span', 'ls-badge ls-badge-pass', 'MITIGATED (DISABLED)'));
            } else {
                stStack.appendChild(el('span', 'ls-badge ls-badge-fail', 'ACTIVE EXPOSURE'));
            }
            if (f.actively_exploited) {
                stStack.appendChild(el('span', 'ls-badge ls-badge-exploited', 'ACTIVELY EXPLOITED'));
            }
            if (f.cisa_kev) {
                stStack.appendChild(el('span', 'ls-badge ls-badge-warn', 'CISA KEV'));
            }
            if (f.detection_source) {
                var evidenceLabel = f.detection_source === 'branch-rule'
                    ? 'Version match · Patch status unverified'
                    : f.detection_source;
                stStack.appendChild(el('span', 'ls-status-note', 'Source: ' + evidenceLabel));
            }
            appendFindingCell(tr, 'Status', stStack);

            // Col 4: Exposure Days
            var exposure = el('div', 'ls-cell-value');
            if (typeof f.exposure_days === 'number') {
                var expEl = el('div', f.exposure_days >= 30 ? 'ls-exposure-days is-urgent' : 'ls-exposure-days', f.exposure_days + 'd');
                exposure.appendChild(expEl);
                if (f.first_exposed_at) {
                    exposure.appendChild(el('span', 'ls-exposure-sub', 'Since ' + String(f.first_exposed_at).slice(0, 10)));
                }
            } else {
                exposure.appendChild(el('span', 'ls-status-note', 'Unknown'));
                exposure.appendChild(el('span', 'ls-exposure-sub', 'Local duration unavailable'));
            }
            appendFindingCell(tr, 'Exposure', exposure);

            // Col 5: Mitigations
            var mitigation = el('div', 'ls-cell-value');
            mitigation.appendChild(buildDetailsAccordion(f));
            appendFindingCell(tr, 'Mitigation', mitigation);

            tbody.appendChild(tr);
        });
    }

    function renderPostureChecks() {
        var posture = currentScenario().snapshot.posture_results || [];
        var grid = qs('[data-role="posture-grid"]');
        clearNode(grid);

        posture.forEach(function (item) {
            var tone = item.status === 'PASS' ? 'pass' : (item.status === 'FAIL' ? 'fail' : 'warn');
            var card = el('article', 'ls-posture-card is-' + tone);

            var head = el('div', 'ls-posture-head');
            head.appendChild(el('h3', 'ls-posture-title', item.title || item.check_id));
            head.appendChild(el('span', 'ls-badge ls-badge-' + tone, item.status));
            card.appendChild(head);

            if (item.pci_reference) {
                card.appendChild(el('span', 'ls-posture-pci', item.pci_reference));
            }
            card.appendChild(el('p', 'ls-posture-summary', item.summary || ''));
            if (item.remediation) {
                card.appendChild(el('p', 'ls-posture-remediation', item.remediation));
            }
            grid.appendChild(card);
        });
    }

    /* Render Executive Report (sandboxed srcdoc) */
    function renderExecutiveReport() {
        var iframe = qs('[data-role="executive-iframe"]');
        if (!iframe) {
            return;
        }
        iframe.srcdoc = currentScenario().exports.executive_html;
    }

    /* Safe Telegram HTML Subset Renderer (allowlist: b, i, code, blockquote) */
    function renderSafeTelegramNodes(htmlStr, container) {
        clearNode(container);
        var parser = new DOMParser();
        var doc = parser.parseFromString('<div>' + String(htmlStr || '') + '</div>', 'text/html');
        var root = doc.body.firstChild;
        var allowed = Object.create(null);
        allowed.B = 'b';
        allowed.STRONG = 'b';
        allowed.I = 'i';
        allowed.EM = 'i';
        allowed.CODE = 'code';
        allowed.BLOCKQUOTE = 'blockquote';

        var dropSubtree = Object.create(null);
        dropSubtree.SCRIPT = true;
        dropSubtree.STYLE = true;
        dropSubtree.NOSCRIPT = true;
        dropSubtree.TEMPLATE = true;
        dropSubtree.IFRAME = true;
        dropSubtree.TITLE = true;

        function walk(source, target) {
            Array.prototype.forEach.call(source.childNodes, function (child) {
                if (child.nodeType === Node.TEXT_NODE) {
                    target.appendChild(document.createTextNode(child.textContent));
                } else if (child.nodeType === Node.ELEMENT_NODE) {
                    var tag = String(child.tagName || '').toUpperCase();
                    if (Object.prototype.hasOwnProperty.call(dropSubtree, tag)) {
                        return;
                    }
                    if (Object.prototype.hasOwnProperty.call(allowed, tag)) {
                        var safeEl = document.createElement(allowed[tag]);
                        walk(child, safeEl);
                        target.appendChild(safeEl);
                    } else {
                        walk(child, target);
                    }
                }
            });
        }

        if (root) {
            walk(root, container);
        }
    }

    function renderAlertPreviews() {
        var scenario = currentScenario();
        var profileAlerts = scenario.alerts[state.alertProfile];

        // Update visibility of stages
        qsa('[data-role="alert-stage"]').forEach(function (stage) {
            if (stage.getAttribute('data-stage') === state.alertChannel) {
                stage.removeAttribute('hidden');
            } else {
                stage.setAttribute('hidden', 'hidden');
            }
        });

        // Hide Technical/Executive switcher for Webhook (always versioned schema payload)
        var profileGroup = qs('[data-role="profile-switch-group"]');
        if (state.alertChannel === 'webhook') {
            profileGroup.setAttribute('hidden', 'hidden');
        } else {
            profileGroup.removeAttribute('hidden');
        }

        // Telegram
        var tgContainer = qs('[data-role="telegram-message"]');
        renderSafeTelegramNodes(profileAlerts.telegram_html, tgContainer);
        var ts = scenario.snapshot.scanned_at;
        var tgTime = qs('[data-role="telegram-time"]');
        if (tgTime && ts) {
            var d = new Date(ts);
            var hh = String(d.getUTCHours()).padStart(2, '0');
            var mm = String(d.getUTCMinutes()).padStart(2, '0');
            tgTime.textContent = hh + ':' + mm + ' UTC';
        }

        // Email
        qs('[data-role="email-subject"]').textContent = profileAlerts.subject;
        var emailIframe = qs('[data-role="email-iframe"]');
        emailIframe.srcdoc = profileAlerts.email_html;

        // Webhook
        var wh = scenario.alerts.webhook;
        var headerLines = Object.keys(wh.headers).map(function (k) {
            return k + ': ' + wh.headers[k];
        }).join('\n');
        qs('[data-role="webhook-headers"]').textContent = headerLines;
        qs('[data-role="webhook-payload"]').textContent = JSON.stringify(wh.payload, null, 2);
    }

    function updateFilterButtons() {
        qsa('[data-role="ls-filter"]').forEach(function (btn) {
            var active = btn.getAttribute('data-filter') === state.filter;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });
    }

    function updateSortUi() {
        qsa('[data-role="ls-sort"]').forEach(function (btn) {
            var isTarget = btn.getAttribute('data-sort-key') === state.sortKey;
            btn.classList.remove('is-sorted', 'is-asc', 'is-desc');
            var th = btn.closest('th');
            if (isTarget) {
                btn.classList.add('is-sorted', state.sortDir === 'asc' ? 'is-asc' : 'is-desc');
                if (th) { th.setAttribute('aria-sort', state.sortDir === 'asc' ? 'ascending' : 'descending'); }
            } else if (th) {
                th.removeAttribute('aria-sort');
            }
        });

        var suffix = state.sortDir === 'asc' ? 'Ascending' : 'Descending';
        if (state.sortKey === 'priority') {
            suffix = state.sortDir === 'desc' ? 'Highest first' : 'Lowest first';
        } else if (state.sortKey === 'seq') {
            suffix = state.sortDir === 'asc' ? 'Apply order #1 first' : 'Reverse order';
        } else if (state.sortKey === 'status') {
            suffix = state.sortDir === 'asc' ? 'Active first' : 'Mitigated first';
        }
        qs('[data-role="ls-sort-label"]').textContent = state.sortLabel + ' (' + suffix + ')';
    }

    function updateSearchClear() {
        var clearBtn = qs('[data-role="ls-search-clear"]');
        if (state.search.length > 0) {
            clearBtn.removeAttribute('hidden');
        } else {
            clearBtn.setAttribute('hidden', 'hidden');
        }
    }

    function switchTab(tabName) {
        state.activeTab = tabName;
        qsa('[data-role="workspace-tab"]').forEach(function (btn) {
            var active = btn.getAttribute('data-tab') === tabName;
            btn.classList.toggle('is-active', active);
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
            btn.tabIndex = active ? 0 : -1;
        });
        qsa('[data-role="tab-panel"]').forEach(function (panel) {
            if (state.data && panel.getAttribute('data-panel') === tabName) {
                panel.removeAttribute('hidden');
            } else {
                panel.setAttribute('hidden', 'hidden');
            }
        });
    }

    function renderAll() {
        renderHeaderAndKpis();
        updateFilterButtons();
        updateSortUi();
        updateSearchClear();
        renderFindingsTable();
        renderPostureChecks();
        renderExecutiveReport();
        renderAlertPreviews();
    }

    function setScanInProgress(inProgress) {
        var scanBtn = qs('[data-role="ls-run-scan"]');
        var btnLabel = qs('[data-role="ls-btn-label"]', scanBtn);
        if (inProgress) {
            scanBtn.setAttribute('aria-disabled', 'true');
            scanBtn.setAttribute('aria-busy', 'true');
        } else {
            scanBtn.removeAttribute('aria-busy');
            scanBtn.removeAttribute('aria-disabled');
        }
        scanBtn.classList.toggle('is-loading', inProgress);
        btnLabel.textContent = inProgress ? 'Simulating…' : 'Simulate Scan';
        qs('#panel-dashboard').classList.toggle('is-scanning', inProgress);
    }

    function runSimulatedScan() {
        if (state.scanTimer !== null) {
            return;
        }
        setScanInProgress(true);
        state.scanTimer = window.setTimeout(function () {
            state.scanTimer = null;
            setScanInProgress(false);
            qsa('.ls-kpi-card').forEach(function (card) {
                card.classList.remove('ls-kpi-refreshed');
                void card.offsetWidth;
                card.classList.add('ls-kpi-refreshed');
            });

            var kpi = computeKpi(currentScenario().snapshot);
            var detailParts = [
                kpi.active + ' active exposure' + (kpi.active === 1 ? '' : 's')
            ];
            if (kpi.mitigated > 0) {
                detailParts.push(kpi.mitigated + ' mitigated');
            }
            detailParts.push(kpi.posturePass + '/' + kpi.postureTotal + ' sample posture checks passed');

            showToast(
                'Simulated Scan Completed',
                'Demo snapshot unchanged. ' + detailParts.join(' · '),
                kpi.overall.tone,
                5500
            );
        }, 780);
    }

    function bindEvents() {
        // Scenario Switcher
        qsa('[data-role="scenario-btn"]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var target = btn.getAttribute('data-scenario');
                if (!state.data || !target || target === state.scenarioKey) {
                    return;
                }
                if (state.scanTimer !== null) {
                    window.clearTimeout(state.scanTimer);
                    state.scanTimer = null;
                    setScanInProgress(false);
                }
                qsa('.ls-kpi-card.ls-kpi-refreshed').forEach(function (card) {
                    card.classList.remove('ls-kpi-refreshed');
                });
                state.scenarioKey = target;
                state.filter = 'all';
                state.search = '';
                state.openDetails = {};
                qs('[data-role="ls-search"]').value = '';

                qsa('[data-role="scenario-btn"]').forEach(function (other) {
                    var active = other.getAttribute('data-scenario') === target;
                    other.classList.toggle('is-active', active);
                    other.setAttribute('aria-pressed', active ? 'true' : 'false');
                });

                renderAll();
                showToast(
                    'Scenario Switched',
                    'Viewing ' + currentScenario().label,
                    currentScenario().snapshot.overall_status === 'PROTECTED' ? 'pass' : 'info',
                    3500
                );
            });
        });

        // Workspace Tabs
        var tabs = qsa('[data-role="workspace-tab"]');
        tabs.forEach(function (btn, index) {
            btn.addEventListener('click', function () {
                switchTab(btn.getAttribute('data-tab'));
            });
            btn.addEventListener('keydown', function (event) {
                var targetIndex;
                switch (event.key) {
                case 'ArrowLeft':
                    targetIndex = (index + tabs.length - 1) % tabs.length;
                    break;
                case 'ArrowRight':
                    targetIndex = (index + 1) % tabs.length;
                    break;
                case 'Home':
                    targetIndex = 0;
                    break;
                case 'End':
                    targetIndex = tabs.length - 1;
                    break;
                default:
                    return;
                }
                event.preventDefault();
                var tab = tabs[targetIndex];
                switchTab(tab.getAttribute('data-tab'));
                tab.focus();
            });
        });

        // Simulate scan
        qs('[data-role="ls-run-scan"]').addEventListener('click', runSimulatedScan);

        // Export Actions
        var mdBtn = qs('[data-role="ls-copy-brief-md"]');
        mdBtn.addEventListener('click', function () {
            copyText(currentScenario().exports.brief_markdown).then(function () {
                flashCopiedButton(mdBtn);
                showToast('Technical Brief Copied', 'Deployment-agnostic Markdown brief ready for Jira, GitHub, or GitLab.', 'pass', 4200);
            }).catch(function () {
                showToast('Copy Blocked by Browser', 'Clipboard access was denied in this browser context.', 'warn', 4500);
            });
        });

        var jsonBtn = qs('[data-role="ls-copy-brief-json"]');
        jsonBtn.addEventListener('click', function () {
            copyText(currentScenario().exports.brief_json).then(function () {
                flashCopiedButton(jsonBtn);
                showToast('JSON Brief Copied', 'Structured LockSonar technical report copied to clipboard.', 'pass', 4200);
            }).catch(function () {
                showToast('Copy Blocked by Browser', 'Clipboard access was denied in this browser context.', 'warn', 4500);
            });
        });

        qs('[data-role="ls-open-executive"]').addEventListener('click', function () {
            switchTab('executive');
            qs('#tab-executive').focus();
        });

        // Executive Report Print / Download
        qs('[data-role="print-executive"]').addEventListener('click', function () {
            var iframe = qs('[data-role="executive-iframe"]');
            if (iframe && iframe.contentWindow) {
                iframe.contentWindow.focus();
                iframe.contentWindow.print();
            }
        });

        qs('[data-role="download-executive"]').addEventListener('click', function () {
            var html = currentScenario().exports.executive_html;
            var blob = new Blob([html], { type: 'text/html;charset=utf-8' });
            var url = URL.createObjectURL(blob);
            var a = document.createElement('a');
            a.href = url;
            a.download = 'locksonar-executive-report-' + state.scenarioKey + '.html';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
            showToast('Executive Report Downloaded', a.download + ' saved locally.', 'pass', 3800);
        });

        // Filters
        qsa('[data-role="ls-filter"]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.filter = btn.getAttribute('data-filter') || 'all';
                updateFilterButtons();
                renderFindingsTable();
            });
        });

        // Search
        var searchInput = qs('[data-role="ls-search"]');
        searchInput.addEventListener('input', function () {
            state.search = searchInput.value;
            updateSearchClear();
            renderFindingsTable();
        });

        qs('[data-role="ls-search-clear"]').addEventListener('click', function () {
            state.search = '';
            searchInput.value = '';
            updateSearchClear();
            renderFindingsTable();
            searchInput.focus();
        });

        // Sortable Column Headers
        qsa('[data-role="ls-sort"]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                var key = btn.getAttribute('data-sort-key');
                var label = btn.getAttribute('data-sort-label');
                var defDir = btn.getAttribute('data-default-dir') || 'asc';
                if (state.sortKey === key) {
                    state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
                } else {
                    state.sortKey = key;
                    state.sortDir = defDir;
                    state.sortLabel = label;
                }
                updateSortUi();
                renderFindingsTable();
            });
        });

        // Alert Previews Channel & Profile Switchers
        qsa('[data-role="alert-channel-btn"]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.alertChannel = btn.getAttribute('data-channel');
                qsa('[data-role="alert-channel-btn"]').forEach(function (other) {
                    var active = other.getAttribute('data-channel') === state.alertChannel;
                    other.classList.toggle('is-active', active);
                    other.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                renderAlertPreviews();
            });
        });

        qsa('[data-role="alert-profile-btn"]').forEach(function (btn) {
            btn.addEventListener('click', function () {
                state.alertProfile = btn.getAttribute('data-profile');
                qsa('[data-role="alert-profile-btn"]').forEach(function (other) {
                    var active = other.getAttribute('data-profile') === state.alertProfile;
                    other.classList.toggle('is-active', active);
                    other.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                renderAlertPreviews();
            });
        });

        var copyWebhookBtn = qs('[data-role="copy-webhook-json"]');
        copyWebhookBtn.addEventListener('click', function () {
            var jsonStr = JSON.stringify(currentScenario().alerts.webhook.payload, null, 2);
            copyText(jsonStr).then(function () {
                flashCopiedButton(copyWebhookBtn);
                showToast('Webhook Payload Copied', 'Versioned schema_version 1.0 JSON payload copied.', 'pass', 3800);
            }).catch(function () {
                showToast('Copy Blocked by Browser', 'Clipboard access was denied in this browser context.', 'warn', 4500);
            });
        });

        // Toast hover pause & close
        var toast = qs('[data-role="ls-toast"]');
        toast.addEventListener('mouseenter', function () {
            if (toastTimers.activeDuration <= 0 || toastTimers.hide === null) {
                return;
            }
            var elapsed = Date.now() - toastTimers.startedAt;
            toastTimers.remainingMs = Math.max(400, toastTimers.remainingMs - elapsed);
            window.clearTimeout(toastTimers.hide);
            toastTimers.hide = null;
            toast.classList.add('is-paused');
        });

        toast.addEventListener('mouseleave', function () {
            if (toastTimers.activeDuration <= 0 || !toast.classList.contains('is-paused')) {
                return;
            }
            toast.classList.remove('is-paused');
            startToastCountdown(toastTimers.remainingMs);
        });

        qs('[data-role="ls-toast-close"]').addEventListener('click', dismissToast);
    }

    function init() {
        bindEvents();
        fetch('data/demo-snapshots.json')
            .then(function (resp) {
                if (!resp.ok) {
                    throw new Error('HTTP ' + resp.status);
                }
                return resp.json();
            })
            .then(function (json) {
                state.data = json;
                qs('[data-role="load-state"]').setAttribute('hidden', 'hidden');
                switchTab(state.activeTab);
                renderAll();
            })
            .catch(function (err) {
                var loadState = qs('[data-role="load-state"]');
                clearNode(loadState);
                loadState.appendChild(el('strong', '', 'Unable to load demo snapshot data'));
                loadState.appendChild(el('p', '', 'Serve the demo over HTTP/HTTPS (GitHub Pages or local web server) so data/demo-snapshots.json can be loaded (' + err.message + ').'));
            });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
