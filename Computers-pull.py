

import json
import os
import requests
from collections import defaultdict
from datetime import datetime



BASE_URL = 'https://app.deepsecurity.trendmicro.com/api'
# API KEY NEEDS TO BE IMPORTED AS A VAR ENV
API_KEY  = '8BEC6851-96F0-D7D3-5002-C1062BC9E89C:CB77AF3B-16F2-F519-1E61-AFF9B2B2CF46:qKhC1TxhgCVVze6qISiL2oJq1f9GcEz+KJH2iBVUVBE='

HEADERS = {
    'api-secret-key': API_KEY,
    'api-version': 'v1',
    'content-type': 'application/json'
}

OUTPUT_FILE   = f'health_check_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.html'
REC_DIR       = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'recommendations')

_am_config_cache = {}

SEVERITY_ORDER = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}

# Maps compliance display_name → section ID used by the filter checkboxes
MODULE_SEC_MAP = {
    'Anti-Malware':             'sec-am',
    'Activity Monitoring':      'sec-act',
    'Web Reputation':           'sec-wr',
    'Device Control':           'sec-dc',
    'Application Control':      'sec-ac',
    'Integrity Monitoring':     'sec-im',
    'Log Inspection':           'sec-li',
    'Firewall':                 'sec-fw',
    'Intrusion Prevention (IPS)': 'sec-ips',
}


# ── Recommendation loader ─────────────────────────────────────────────────────

def load_recommendations():
    """Return list of all check dicts from per-module JSON files, enriched with display_name."""
    all_checks = []
    if not os.path.isdir(REC_DIR):
        print(f'[WARN] Recommendations directory not found: {REC_DIR}')
        return all_checks
    for fname in sorted(os.listdir(REC_DIR)):
        if not fname.endswith('.json'):
            continue
        path = os.path.join(REC_DIR, fname)
        with open(path) as f:
            data = json.load(f)
        display = data.get('display_name', data.get('module', fname))
        for chk in data.get('checks', []):
            chk['display_name'] = display
            all_checks.append(chk)
    return all_checks


# ── Field evaluation helpers ──────────────────────────────────────────────────

def get_nested(obj, path):
    """Resolve a dot-notation path through nested dicts. Returns None if any key is missing."""
    val = obj
    for part in path.split('.'):
        if not isinstance(val, dict):
            return None
        val = val.get(part)
    return val


def eval_check(actual, check):
    operator = check.get('operator', 'eq')
    expected = check.get('expected', '')

    if operator == 'nonempty':
        # Pass when actual is a non-empty value (list, string, number != 0)
        if actual is None:
            return False
        if isinstance(actual, list):
            return len(actual) > 0
        return bool(actual) and str(actual).strip().lower() not in ('', 'none', 'n/a', '0', 'false')

    if actual is None:
        return False

    actual_str   = str(actual).strip().lower()
    expected_str = str(expected).strip().lower()

    if operator == 'eq':
        return actual_str == expected_str
    if operator == 'ne':
        return actual_str != expected_str
    if operator == 'contains':
        return expected_str in actual_str
    if operator == 'gte':
        try:
            return float(actual) >= float(expected)
        except (TypeError, ValueError):
            return False
    if operator == 'lte':
        try:
            return float(actual) <= float(expected)
        except (TypeError, ValueError):
            return False
    return False


def check_computer_compliance(computer, checks):
    """
    Evaluate a single computer against all loaded checks.
    Returns list of result dicts: {check, passed, actual}.
    """
    results = []
    am      = computer.get('antiMalware') or {}
    rt_cfg  = get_am_config(am.get('realTimeScanConfigurationID'))

    for chk in checks:
        source = chk.get('source', 'computer')

        if source == 'computer':
            actual = get_nested(computer, chk['field_path'])

        elif source == 'am_config':
            config_type = chk.get('config_type', 'realTimeScan')
            if config_type == 'realTimeScan':
                cfg = rt_cfg
            elif config_type == 'manualScan':
                cfg = get_am_config(am.get('manualScanConfigurationID'))
            elif config_type == 'scheduledScan':
                cfg = get_am_config(am.get('scheduledScanConfigurationID'))
            else:
                cfg = {}
            actual = get_nested(cfg, chk['field_path']) if cfg else None

        else:
            actual = None

        passed = eval_check(actual, chk)
        results.append({'check': chk, 'passed': passed, 'actual': actual})

    return results


# ── API helpers ───────────────────────────────────────────────────────────────

def get_am_config(config_id):
    if not config_id:
        return {}
    if config_id in _am_config_cache:
        return _am_config_cache[config_id]
    r = requests.get(f'{BASE_URL}/antimalwareconfigurations/{config_id}', headers=HEADERS)
    cfg = r.json() if r.ok else {}
    _am_config_cache[config_id] = cfg
    return cfg


def get_all_computers():
    computers = []
    params = {'maxItems': 5000, 'expand': 'all'}
    r = requests.get(f'{BASE_URL}/computers', headers=HEADERS, params=params)
    if not r.ok:
        print(f'Failed to fetch computers: {r.status_code} {r.text}')
        return computers
    data = r.json()
    computers.extend(data.get('computers', []))
    while data.get('next'):
        params['searchAfter'] = data['next']
        r = requests.get(f'{BASE_URL}/computers', headers=HEADERS, params=params)
        if not r.ok:
            break
        data = r.json()
        computers.extend(data.get('computers', []))
    return computers


def has_exclusions(am_config):
    return any(am_config.get(f) for f in [
        'excludedDirectoryListID', 'excludedFileExtensionListID',
        'excludedFileListID', 'excludedProcessImageFileListID',
    ])


def host_entry(c, extra=None):
    entry = {
        'hostname': c.get('hostName', 'Unknown'),
        'ip':       c.get('lastIPUsed', ''),
        'platform': c.get('platform', ''),
    }
    if extra:
        entry.update(extra)
    return entry


# ── Analysis ──────────────────────────────────────────────────────────────────

def analyze(computers, checks):
    total = len(computers)

    def bucket():
        return {'count': 0, 'computers': []}

    am_enabled         = bucket()
    am_realtime        = bucket()
    am_scheduled       = bucket()
    am_manual          = bucket()
    am_realtime_compliant = bucket()
    am_exclusions      = bucket()

    act_enabled        = bucket()
    act_detection      = bucket()

    wr_enabled         = bucket()
    wr_security_levels = defaultdict(int)

    dc_enabled         = bucket()

    ac_enabled         = bucket()
    ac_modes           = defaultdict(int)

    im_enabled         = bucket()
    im_realtime        = bucket()
    im_rules           = bucket()

    li_enabled         = bucket()
    li_rules           = bucket()
    li_recs            = bucket()

    fw_enabled         = bucket()
    fw_rules           = bucket()

    ips_enabled        = bucket()
    ips_prevent        = bucket()
    ips_detect         = bucket()
    ips_tls_in         = bucket()
    ips_tls_out        = bucket()
    ips_recs           = bucket()

    # Compliance: per-check fail list and per-module aggregate
    compliance_failures = defaultdict(list)   # check_id → [host_entry, ...]
    compliance_by_module = defaultdict(lambda: {'passed': 0, 'total': 0})

    def add(bucket_obj, c, extra=None):
        bucket_obj['count'] += 1
        bucket_obj['computers'].append(host_entry(c, extra))

    for c in computers:

        # ── Anti-Malware ──────────────────────────────────────────────────────
        am = c.get('antiMalware') or {}
        if am.get('state') == 'on':
            add(am_enabled, c)
            rt_id    = am.get('realTimeScanConfigurationID')
            sched_id = am.get('scheduledScanConfigurationID')
            man_id   = am.get('manualScanConfigurationID')
            if rt_id:
                rt_cfg = get_am_config(rt_id)
                add(am_realtime, c, {'config': rt_cfg.get('name', str(rt_id))})
                rt_cfg_json = rt_cfg.get('realTimeScan')
 #               print(rt_cfg.get('documentExploitProtectionEnabled'))
                if rt_cfg.get('realTimeScan') == 'read-write':
                    add(am_realtime_compliant, c)
                # ── Exclusion list counts ─────────────────────────────────────
                exc_dir_items, exc_file_items, exc_ext_items = [], [], []

                dir_list_id = rt_cfg.get('excludedDirectoryListID')
                if dir_list_id:
                    r_dir = requests.get(f'{BASE_URL}/directorylists/{dir_list_id}', headers=HEADERS)
                    if r_dir.ok:
                        exc_dir_items = r_dir.json().get('items', [])

                file_list_id = rt_cfg.get('excludedFileListID')
                if file_list_id:
                    r_file = requests.get(f'{BASE_URL}/filelists/{file_list_id}', headers=HEADERS)
                    if r_file.ok:
                        exc_file_items = r_file.json().get('items', [])

                ext_list_id = rt_cfg.get('excludedFileExtensionListID')
                if ext_list_id:
                    r_ext = requests.get(f'{BASE_URL}/fileextensionlists/{ext_list_id}', headers=HEADERS)
                    if r_ext.ok:
                        exc_ext_items = r_ext.json().get('items', [])

                exc_total = len(exc_dir_items) + len(exc_file_items) + len(exc_ext_items)
                exc_warning = exc_total > 100
                if exc_total > 0:
                    add(am_exclusions, c, {
                        'exc_dir_count':   len(exc_dir_items),
                        'exc_file_count':  len(exc_file_items),
                        'exc_ext_count':   len(exc_ext_items),
                        'exc_total':       exc_total,
                        'exc_warning':     exc_warning,
                        'exc_dirs':        exc_dir_items,
                        'exc_files':       exc_file_items,
                        'exc_extensions':  exc_ext_items,
                    })
            if sched_id:
                sched_cfg = get_am_config(sched_id)
                add(am_scheduled, c, {'config': sched_cfg.get('name', str(sched_id))})
            if man_id:
                man_cfg = get_am_config(man_id)
                add(am_manual, c, {'config': man_cfg.get('name', str(man_id))})

        # ── Activity Monitoring ───────────────────────────────────────────────
        act = c.get('activityMonitoring') or am.get('behaviorMonitoring') or {}
        if act.get('state') == 'on':
            add(act_enabled, c)
            if act.get('detectionModeEnabled') or act.get('scanType', '').lower() == 'detection':
                add(act_detection, c)

        # ── Web Reputation ────────────────────────────────────────────────────
        wr = c.get('webReputation') or {}
        if wr.get('state') == 'on':
            level = wr.get('securityLevel') or 'Unknown'
            add(wr_enabled, c, {'security_level': level})
            wr_security_levels[level] += 1

        # ── Device Control ────────────────────────────────────────────────────
        dc = c.get('deviceControl') or {}
        if dc.get('state') == 'on':
            add(dc_enabled, c)

        # ── Application Control ───────────────────────────────────────────────
        ac = c.get('applicationControl') or {}
        if ac.get('state') == 'on':
            if ac.get('blockUnrecognizedSoftware') is True:
                mode = 'Enforcement (Block)'
            elif ac.get('blockUnrecognizedSoftware') is False:
                mode = 'Detection (Allow)'
            else:
                mode = 'Unknown'
            add(ac_enabled, c, {'mode': mode})
            ac_modes[mode] += 1

        # ── Integrity Monitoring ──────────────────────────────────────────────
        im = c.get('integrityMonitoring') or {}
        if im.get('state') == 'on':
            add(im_enabled, c)
            if im.get('realTimeScanEnabled') or im.get('scanMode', '').lower() == 'real-time':
                add(im_realtime, c)
            if im.get('ruleIDs'):
                add(im_rules, c, {'rule_count': len(im['ruleIDs'])})

        # ── Log Inspection ────────────────────────────────────────────────────
        li = c.get('logInspection') or {}
        if li.get('state') == 'on':
            add(li_enabled, c)
            if li.get('ruleIDs'):
                add(li_rules, c, {'rule_count': len(li['ruleIDs'])})
            if li.get('lastRecommendationScanDate') or \
               li.get('recommendationScanMode', '') not in ('', 'off', None):
                add(li_recs, c)

        # ── Firewall ──────────────────────────────────────────────────────────
        fw = c.get('firewall') or {}
        if fw.get('state') == 'on':
            add(fw_enabled, c)
            if fw.get('ruleIDs'):
                add(fw_rules, c, {'rule_count': len(fw['ruleIDs'])})

        # ── Intrusion Prevention ──────────────────────────────────────────────
        ips = c.get('intrusionPrevention') or {}
        if ips.get('state') == 'prevent' or ips.get('state') == 'detect':
            add(ips_enabled, c)
            state    = ips.get('state')
            behavior = ips.get('behavior', '').lower()
            mode     = ips.get('recommendationScanMode', ips.get('mode', '')).lower()
            if 'prevent' in state:
                add(ips_prevent, c)
            elif 'detect' in state:
                add(ips_detect, c)
            tls = c.get('computerSettings') or {}
            if (tls.get('intrusionPreventionSettingInspectInboundTlsTrafficEnabled') or {}).get('value') == 'true':
                add(ips_tls_in, c)
            if (tls.get('intrusionPreventionSettingInspectOutboundTlsTrafficEnabled') or {}).get('value') == 'true':
                add(ips_tls_out, c)
            if (tls.get('intrusionPreventionSettingAutoApplyRecommendationsEnabled') or {}).get('value') == 'Yes':
                add(ips_recs, c)

        # ── Compliance health check ───────────────────────────────────────────
        if checks:
            results = check_computer_compliance(c, checks)
            for r in results:
                chk    = r['check']
                mod    = chk.get('display_name', chk.get('module', ''))
                chk_id = chk['id']
                compliance_by_module[mod]['total'] += 1
                if r['passed']:
                    compliance_by_module[mod]['passed'] += 1
                else:
                    compliance_failures[chk_id].append({
                        'hostname': c.get('hostName', 'Unknown'),
                        'ip':       c.get('lastIPUsed', ''),
                        'platform': c.get('platform', ''),
                        'actual':   str(r['actual']) if r['actual'] is not None else 'N/A',
                        'check_id': chk_id,
                    })

    # Compute per-module score
    for mod_data in compliance_by_module.values():
        t = mod_data['total']
        p = mod_data['passed']
        mod_data['score'] = round(100 * p / t, 1) if t else 0

    return {
        'total': total,
        'am':  {'enabled': am_enabled, 'realtime': am_realtime, 'scheduled': am_scheduled,
                'manual': am_manual, 'smartscan': am_realtime_compliant, 'exclusions': am_exclusions},
        'act': {'enabled': act_enabled, 'detection': act_detection},
        'wr':  {'enabled': wr_enabled, 'security_levels': dict(wr_security_levels)},
        'dc':  {'enabled': dc_enabled},
        'ac':  {'enabled': ac_enabled, 'modes': dict(ac_modes)},
        'im':  {'enabled': im_enabled, 'realtime': im_realtime, 'rules': im_rules},
        'li':  {'enabled': li_enabled, 'rules': li_rules, 'recs': li_recs},
        'fw':  {'enabled': fw_enabled, 'rules': fw_rules},
        'ips': {'enabled': ips_enabled, 'prevent': ips_prevent, 'detect': ips_detect,
                'tls_in': ips_tls_in, 'tls_out': ips_tls_out, 'recs': ips_recs},
        'compliance': {
            'checks':       checks,
            'by_module':    dict(compliance_by_module),
            'failures':     dict(compliance_failures),
        },
    }


# ── HTML helpers ──────────────────────────────────────────────────────────────

def pct(part, total):
    return f'{(part / total * 100):.1f}%' if total else '0%'


def stat_card(label, metric_key, count, total, color):
    p = pct(count, total)
    return f'''
      <div class="card" onclick="openModal('{metric_key}','{label}')" title="Click to see device list">
        <div class="card-label">{label}</div>
        <div class="card-value" style="color:{color}">{count}</div>
        <div class="card-pct">{p} of {total} devices</div>
        <div class="bar-bg"><div class="bar-fill" style="width:{p};background:{color}"></div></div>
        <div class="card-hint">&#128269; click to drill down</div>
      </div>'''


def section(title, icon, color, cards_html, extra_html='', section_id=''):
    id_attr = f' id="{section_id}"' if section_id else ''
    return f'''
    <div class="section"{id_attr} style="border-top:4px solid {color}">
      <h2>{icon} {title}</h2>
      <div class="cards">{cards_html}</div>
      {extra_html}
    </div>'''


def breakdown_table(title, data):
    if not data:
        return ''
    rows = ''.join(
        f'<tr><td>{k}</td><td>{v}</td></tr>'
        for k, v in sorted(data.items(), key=lambda x: -x[1])
    )
    return f'''
      <div class="table-title">{title}</div>
      <table>
        <thead><tr><th>Category</th><th>Device Count</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>'''


def score_color(score):
    if score >= 90: return '#155724'
    if score >= 70: return '#856404'
    return '#721c24'


def score_bg(score):
    if score >= 90: return '#d4edda'
    if score >= 70: return '#fff3cd'
    return '#f8d7da'


def grade(score):
    if score >= 90: return 'A'
    if score >= 85: return 'B'
    if score >= 65: return 'C'
    if score >= 50: return 'D'
    return 'F'


def build_compliance_section(compliance, total):
    checks   = compliance['checks']
    by_mod   = compliance['by_module']
    failures = compliance['failures']

    if not checks:
        return ''

    # Overall score across all checks × all computers
    all_total  = sum(v['total']  for v in by_mod.values())
    all_passed = sum(v['passed'] for v in by_mod.values())
    overall    = round(100 * all_passed / all_total, 1) if all_total else 0
    ov_bg      = score_bg(overall)
    ov_fg      = score_color(overall)
    ov_gr      = grade(overall)

    # Per-module mini cards
    mod_cards = ''
    for mod, mv in sorted(by_mod.items()):
        bg    = score_bg(mv['score'])
        fg    = score_color(mv['score'])
        bar_w = f"{mv['score']}%"
        sec   = MODULE_SEC_MAP.get(mod, '')
        mod_cards += f'''
        <div class="hc-mod-card" data-sec="{sec}">
          <div class="hc-mod-name">{mod}</div>
          <div class="hc-bar-wrap"><div class="hc-bar" style="width:{bar_w};background:{fg}"></div></div>
          <div class="hc-mod-pct" style="color:{fg}">{mv["score"]}% &nbsp;<span style="font-weight:400;color:#888">({mv["passed"]}/{mv["total"]} checks)</span></div>
        </div>'''

    # Build checks table (failed entries grouped by check)
    table_rows = ''
    check_index = {chk['id']: chk for chk in checks}
    for chk_id, fail_list in sorted(
        failures.items(),
        key=lambda kv: SEVERITY_ORDER.get(check_index.get(kv[0], {}).get('severity', 'low'), 9)
    ):
        chk      = check_index.get(chk_id, {})
        sev      = chk.get('severity', '')
        desc     = chk.get('description', chk_id)
        expected = chk.get('expected', '')
        mod_name = chk.get('display_name', chk.get('module', ''))
        count    = len(fail_list)
        pct_val  = f'{count/total*100:.1f}%' if total else '0%'
        sev_cls  = f'sev-{sev}'
        sec      = MODULE_SEC_MAP.get(mod_name, '')
        # Collapse detail rows
        detail_rows = ''.join(
            f'<tr class="fail-detail" data-sec="{sec}"><td></td><td style="padding-left:24px;color:#555">{e["hostname"]}</td>'
            f'<td style="color:#555">{e["ip"]}</td>'
            f'<td style="color:#555">{e["platform"]}</td>'
            f'<td style="color:#c0392b">{e["actual"]}</td><td></td><td></td></tr>'
            for e in fail_list[:20]  # cap at 20 rows per check for readability
        )
        more = f'<tr class="fail-detail" data-sec="{sec}"><td colspan="7" style="padding-left:24px;color:#aaa;font-style:italic">…and {count-20} more</td></tr>' if count > 20 else ''
        table_rows += f'''
        <tr class="fail-row" data-sec="{sec}" onclick="toggleDetail(this)">
          <td><span class="sev-badge {sev_cls}">{sev}</span></td>
          <td>{mod_name}</td>
          <td>{desc}</td>
          <td style="color:#721c24;font-weight:700">{count} <span style="font-weight:400;color:#aaa">({pct_val})</span></td>
          <td style="color:#888">{expected}</td>
          <td><span class="chk-fail">✗ FAIL</span></td>
          <td style="color:#888;font-size:11px">▶ expand</td>
        </tr>
        {detail_rows}{more}'''

    return f'''
    <div class="section" id="sec-compliance" style="border-top:4px solid #2c3e50">
      <h2>&#9989; Best Practice Health Check Compliance</h2>

      <div style="display:flex;align-items:center;gap:20px;margin-bottom:18px">
        <div class="score-circle" style="background:{ov_bg};color:{ov_fg}">
          <span class="grade-lbl">{ov_gr}</span>
          <span class="pct-lbl">{overall}%</span>
        </div>
        <div>
          <div style="font-size:1.1rem;font-weight:700;color:#2c3e50">Overall Compliance: {overall}%</div>
          <div style="font-size:.85rem;color:#666">{all_passed} of {all_total} check-instances passed across {total} devices</div>
        </div>
      </div>

      <div class="hc-mod-grid">{mod_cards}</div>

      {'<div class="table-title">Failed Checks — click a row to expand affected devices</div>' if table_rows else '<p style="color:#27ae60;font-weight:600;margin-top:12px">&#10003; All checks passed across all devices!</p>'}
      {'<table class="findings-table"><thead><tr><th>Severity</th><th>Module</th><th>Check</th><th>Failing Devices</th><th>Expected</th><th>Status</th><th></th></tr></thead><tbody>' + table_rows + '</tbody></table>' if table_rows else ''}
    </div>'''


def build_html(stats):
    total      = stats['total']
    am         = stats['am']
    act        = stats['act']
    wr         = stats['wr']
    dc         = stats['dc']
    ac         = stats['ac']
    im         = stats['im']
    li         = stats['li']
    fw         = stats['fw']
    ips        = stats['ips']
    compliance = stats['compliance']
    now        = datetime.now().strftime('%Y-%m-%d %H:%M')

    def c_list(bucket):
        return bucket['computers']

    js_data = {
        'am_enabled':    c_list(am['enabled']),
        'am_realtime':   c_list(am['realtime']),
        'am_scheduled':  c_list(am['scheduled']),
        'am_manual':     c_list(am['manual']),
        'am_smartscan':  c_list(am['smartscan']),
        'am_exclusions': c_list(am['exclusions']),
        'act_enabled':   c_list(act['enabled']),
        'act_detection': c_list(act['detection']),
        'wr_enabled':    c_list(wr['enabled']),
        'dc_enabled':    c_list(dc['enabled']),
        'ac_enabled':    c_list(ac['enabled']),
        'im_enabled':    c_list(im['enabled']),
        'im_realtime':   c_list(im['realtime']),
        'im_rules':      c_list(im['rules']),
        'li_enabled':    c_list(li['enabled']),
        'li_rules':      c_list(li['rules']),
        'li_recs':       c_list(li['recs']),
        'fw_enabled':    c_list(fw['enabled']),
        'fw_rules':      c_list(fw['rules']),
        'ips_enabled':   c_list(ips['enabled']),
        'ips_prevent':   c_list(ips['prevent']),
        'ips_detect':    c_list(ips['detect']),
        'ips_tls_in':    c_list(ips['tls_in']),
        'ips_tls_out':   c_list(ips['tls_out']),
        'ips_recs':      c_list(ips['recs']),
    }

    def n(b):  return b['count']

    am_cards = (
        stat_card('AM Enabled',             'am_enabled',    n(am['enabled']),    total, '#27ae60') +
        stat_card('Real-Time Scan',          'am_realtime',   n(am['realtime']),   total, '#2ecc71') +
        stat_card('Scheduled Scan',          'am_scheduled',  n(am['scheduled']),  total, '#16a085') +
        stat_card('Manual Scan',             'am_manual',     n(am['manual']),     total, '#1abc9c') +
        stat_card('Real-Time Scan Compliant', 'am_smartscan',  n(am['smartscan']),  total, '#2980b9') +
        stat_card('Devices with Exclusions', 'am_exclusions', n(am['exclusions']), total, '#e67e22')
    )
    act_cards = (
        stat_card('Activity Monitoring On', 'act_enabled',   n(act['enabled']),   total, '#8e44ad') +
        stat_card('Detection Mode Only',    'act_detection', n(act['detection']), total, '#9b59b6')
    )
    wr_cards  = stat_card('Web Reputation Enabled', 'wr_enabled', n(wr['enabled']), total, '#2980b9')
    dc_cards  = stat_card('Device Control Enabled', 'dc_enabled', n(dc['enabled']), total, '#d35400')
    ac_cards  = stat_card('App Control Enabled',    'ac_enabled', n(ac['enabled']), total, '#c0392b')
    im_cards  = (
        stat_card('IM Enabled',        'im_enabled',  n(im['enabled']),  total, '#27ae60') +
        stat_card('Real-Time Scan On', 'im_realtime', n(im['realtime']), total, '#2ecc71') +
        stat_card('Rules Assigned',    'im_rules',    n(im['rules']),    total, '#16a085')
    )
    li_cards  = (
        stat_card('Log Inspection On',   'li_enabled', n(li['enabled']), total, '#8e44ad') +
        stat_card('Rules Assigned',      'li_rules',   n(li['rules']),   total, '#9b59b6') +
        stat_card('Recommendations Ran', 'li_recs',    n(li['recs']),    total, '#6c3483')
    )
    fw_cards  = (
        stat_card('Firewall Enabled', 'fw_enabled', n(fw['enabled']), total, '#e74c3c') +
        stat_card('Rules Assigned',   'fw_rules',   n(fw['rules']),   total, '#c0392b')
    )
    ips_cards = (
        stat_card('IPS Enabled',             'ips_enabled', n(ips['enabled']),  total, '#2c3e50') +
        stat_card('Prevent Mode',            'ips_prevent', n(ips['prevent']),  total, '#e74c3c') +
        stat_card('Detect Mode',             'ips_detect',  n(ips['detect']),   total, '#e67e22') +
        stat_card('TLS Inbound Inspection',  'ips_tls_in',  n(ips['tls_in']),   total, '#2980b9') +
        stat_card('TLS Outbound Inspection', 'ips_tls_out', n(ips['tls_out']),  total, '#3498db') +
        stat_card('Recommendations Ran',     'ips_recs',    n(ips['recs']),     total, '#1abc9c')
    )

    compliance_html = build_compliance_section(compliance, total)
    js_blob         = json.dumps(js_data, ensure_ascii=False)

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Trend Micro Deep Security — Health Check Report</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f0f2f5;
      color: #2c3e50;
    }}
    header {{
      background: linear-gradient(135deg, #c0392b 0%, #922b21 100%);
      color: #fff;
      padding: 28px 40px;
    }}
    header h1 {{ font-size: 1.8rem; font-weight: 700; letter-spacing: -.3px; }}
    header p  {{ margin-top: 6px; font-size: .88rem; opacity: .85; }}
    .summary-bar {{
      background: #fff;
      border-bottom: 1px solid #dde1e7;
      padding: 14px 40px;
      display: flex;
      flex-wrap: wrap;
      gap: 28px;
      font-size: .88rem;
      color: #666;
    }}
    .summary-bar span strong {{ color: #2c3e50; font-size: 1rem; }}
    main {{ padding: 32px 40px; max-width: 1500px; margin: 0 auto; }}
    .section {{
      background: #fff;
      border-radius: 10px;
      box-shadow: 0 2px 8px rgba(0,0,0,.07);
      padding: 26px 30px;
      margin-bottom: 24px;
    }}
    .section h2 {{
      font-size: 1.08rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .05em;
      margin-bottom: 18px;
      padding-bottom: 10px;
      border-bottom: 1px solid #eef0f3;
      color: #34495e;
    }}
    .cards {{ display: flex; flex-wrap: wrap; gap: 14px; }}
    .card {{
      background: #f8f9fb;
      border-radius: 8px;
      padding: 16px 20px;
      min-width: 160px;
      flex: 1 1 160px;
      max-width: 220px;
      border: 1px solid #e8eaed;
      cursor: pointer;
      transition: box-shadow .15s, transform .15s;
      user-select: none;
    }}
    .card:hover {{ box-shadow: 0 4px 16px rgba(0,0,0,.12); transform: translateY(-2px); }}
    .card-label {{ font-size: .72rem; font-weight: 700; color: #888; text-transform: uppercase; letter-spacing: .05em; }}
    .card-value {{ font-size: 2rem; font-weight: 800; margin: 6px 0 2px; line-height: 1; }}
    .card-pct   {{ font-size: .75rem; color: #999; margin-bottom: 10px; }}
    .bar-bg     {{ background: #e8eaed; border-radius: 4px; height: 4px; margin-bottom: 8px; }}
    .bar-fill   {{ height: 4px; border-radius: 4px; }}
    .card-hint  {{ font-size: .68rem; color: #bbb; }}
    .table-title {{
      font-size: .8rem; font-weight: 700; text-transform: uppercase;
      letter-spacing: .05em; color: #777; margin: 20px 0 6px;
    }}
    table {{ border-collapse: collapse; width: 100%; font-size: .86rem; }}
    th, td {{ padding: 9px 14px; text-align: left; border-bottom: 1px solid #f0f0f0; }}
    th {{
      background: #f5f6f8; font-weight: 600; color: #555;
      font-size: .78rem; text-transform: uppercase; letter-spacing: .04em;
      position: sticky; top: 0;
    }}
    tr:last-child td {{ border-bottom: none; }}
    tr:hover td {{ background: #fafbfc; }}

    /* ── Compliance section ── */
    .score-circle {{
      width: 68px; height: 68px; border-radius: 50%;
      display: flex; flex-direction: column;
      align-items: center; justify-content: center;
      font-weight: 700; flex-shrink: 0;
    }}
    .grade-lbl {{ font-size: 24px; line-height: 1; }}
    .pct-lbl   {{ font-size: 11px; line-height: 1; margin-top: 2px; }}
    .hc-mod-grid {{
      display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px;
    }}
    .hc-mod-card {{
      border: 1px solid #e0e0e0; border-radius: 6px;
      padding: 8px 14px; background: #fafafa; min-width: 180px; flex: 1 1 180px; max-width: 240px;
    }}
    .hc-mod-name {{ font-size: 11px; color: #666; margin-bottom: 4px; font-weight: 600; }}
    .hc-bar-wrap {{ background: #eee; border-radius: 4px; height: 5px; margin: 4px 0; overflow: hidden; }}
    .hc-bar      {{ height: 5px; border-radius: 4px; }}
    .hc-mod-pct  {{ font-size: 12px; font-weight: 700; }}
    .findings-table {{ margin-top: 8px; }}
    .findings-table th {{ background: #f0f4f8; color: #444; }}
    .fail-row {{ cursor: pointer; background: #fff8f8; }}
    .fail-row:hover td {{ background: #fdf0f0; }}
    .fail-detail {{ display: none; background: #fafafa; }}
    .fail-detail.open {{ display: table-row; }}
    .sev-badge {{
      display: inline-block; font-size: 10px; padding: 2px 7px;
      border-radius: 3px; font-weight: 700;
    }}
    .sev-critical {{ background: #f8d7da; color: #721c24; }}
    .sev-high     {{ background: #fde8c8; color: #7d4608; }}
    .sev-medium   {{ background: #fff3cd; color: #856404; }}
    .sev-low      {{ background: #e2e3e5; color: #383d41; }}
    .chk-fail     {{ color: #721c24; font-weight: 700; }}

    /* ── Modal ── */
    #modal-overlay {{
      display: none;
      position: fixed; inset: 0;
      background: rgba(0,0,0,.45);
      z-index: 1000;
      align-items: center;
      justify-content: center;
    }}
    #modal-overlay.open {{ display: flex; }}
    #modal {{
      background: #fff;
      border-radius: 12px;
      width: 90%;
      max-width: 860px;
      max-height: 85vh;
      display: flex;
      flex-direction: column;
      box-shadow: 0 20px 60px rgba(0,0,0,.25);
      overflow: hidden;
    }}
    #modal-header {{
      padding: 18px 24px;
      background: #2c3e50;
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }}
    #modal-title {{ font-size: 1rem; font-weight: 700; }}
    #modal-count {{ font-size: .85rem; opacity: .75; margin-top: 2px; }}
    #modal-close {{
      background: none; border: none; color: #fff;
      font-size: 1.4rem; cursor: pointer; line-height: 1; padding: 0 4px;
    }}
    #modal-search {{
      padding: 10px 16px;
      border: none;
      border-bottom: 1px solid #eee;
      font-size: .88rem;
      outline: none;
      width: 100%;
    }}
    #modal-body {{ overflow-y: auto; flex: 1; }}
    #modal-body table {{ font-size: .84rem; }}
    #modal-body th {{ top: 0; }}
    #no-results {{ padding: 32px; text-align: center; color: #aaa; font-size: .9rem; }}

    footer {{
      text-align: center; padding: 24px;
      font-size: .76rem; color: #bbb;
    }}

    /* ── Module filter bar ── */
    #filter-bar {{
      background: #fff;
      border-bottom: 1px solid #dde1e7;
      padding: 12px 40px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 20px;
    }}
    #filter-bar .filter-label {{
      font-size: .75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: .05em;
      color: #888;
      margin-right: 6px;
      white-space: nowrap;
    }}
    #filter-bar label {{
      display: inline-flex;
      align-items: center;
      gap: 5px;
      font-size: .82rem;
      color: #2c3e50;
      cursor: pointer;
      padding: 4px 10px;
      border: 1px solid #dde1e7;
      border-radius: 20px;
      background: #f8f9fb;
      transition: background .12s, border-color .12s;
      user-select: none;
    }}
    #filter-bar label:hover {{ background: #eef0f3; border-color: #c0c6cf; }}
    #filter-bar input[type=checkbox]:checked + span {{ font-weight: 700; }}
    #filter-bar label:has(input:checked) {{ background: #eaf4fb; border-color: #2980b9; }}
    .filter-divider {{
      width: 1px; height: 22px; background: #dde1e7; margin: 0 4px;
    }}
    #btn-all, #btn-none {{
      font-size: .75rem;
      padding: 4px 12px;
      border-radius: 20px;
      border: 1px solid #c0c6cf;
      background: #f0f2f5;
      cursor: pointer;
      color: #555;
      font-weight: 600;
    }}
    #btn-all:hover, #btn-none:hover {{ background: #dde1e7; }}
    .section.hidden {{ display: none; }}
  </style>
</head>
<body>

<header>
  <h1>&#128737; Trend Micro Deep Security &mdash; Health Check Report</h1>
  <p>Generated: {now} &nbsp;&bull;&nbsp; Total devices analysed: <strong>{total}</strong></p>
</header>

<div class="summary-bar">
  <span>Total Devices: <strong>{total}</strong></span>
  <span>Anti-Malware: <strong>{n(am['enabled'])}</strong></span>
  <span>Activity Monitoring: <strong>{n(act['enabled'])}</strong></span>
  <span>Web Reputation: <strong>{n(wr['enabled'])}</strong></span>
  <span>Device Control: <strong>{n(dc['enabled'])}</strong></span>
  <span>Application Control: <strong>{n(ac['enabled'])}</strong></span>
  <span>Integrity Monitoring: <strong>{n(im['enabled'])}</strong></span>
  <span>Log Inspection: <strong>{n(li['enabled'])}</strong></span>
  <span>Firewall: <strong>{n(fw['enabled'])}</strong></span>
  <span>Intrusion Prevention: <strong>{n(ips['enabled'])}</strong></span>
</div>

<div id="filter-bar">
  <span class="filter-label">&#128270; Show Modules:</span>
  <button id="btn-all"  onclick="setAll(true)">All</button>
  <button id="btn-none" onclick="setAll(false)">None</button>
  <div class="filter-divider"></div>
  <label><input type="checkbox" checked onchange="toggleSection('sec-compliance'  ,this.checked)"><span>&#9989; Best Practice</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-am'          ,this.checked)"><span>&#129421; Anti-Malware</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-act'         ,this.checked)"><span>&#128270; Activity Monitoring</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-wr'          ,this.checked)"><span>&#127760; Web Reputation</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-dc'          ,this.checked)"><span>&#128229; Device Control</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-ac'          ,this.checked)"><span>&#128274; Application Control</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-im'          ,this.checked)"><span>&#9989; Integrity Monitoring</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-li'          ,this.checked)"><span>&#128203; Log Inspection</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-fw'          ,this.checked)"><span>&#128293; Firewall</span></label>
  <label><input type="checkbox" checked onchange="toggleSection('sec-ips'         ,this.checked)"><span>&#128272; Intrusion Prevention</span></label>
</div>

<main>
  {compliance_html}
  {section('Anti-Malware', '&#129421;', '#27ae60', am_cards, section_id='sec-am')}
  {section('Activity Monitoring', '&#128270;', '#8e44ad', act_cards, section_id='sec-act')}
  {section('Web Reputation', '&#127760;', '#2980b9', wr_cards,
      breakdown_table('Security Level Breakdown', wr['security_levels']), section_id='sec-wr')}
  {section('Device Control', '&#128229;', '#d35400', dc_cards, section_id='sec-dc')}
  {section('Application Control', '&#128274;', '#c0392b', ac_cards,
      breakdown_table('Enforcement Mode Breakdown', ac['modes']), section_id='sec-ac')}
  {section('Integrity Monitoring', '&#9989;', '#16a085', im_cards, section_id='sec-im')}
  {section('Log Inspection', '&#128203;', '#6c3483', li_cards, section_id='sec-li')}
  {section('Firewall', '&#128293;', '#e74c3c', fw_cards, section_id='sec-fw')}
  {section('Intrusion Prevention', '&#128272;', '#2c3e50', ips_cards, section_id='sec-ips')}
</main>

<footer>Trend Micro Deep Security &mdash; Automated Health Check &mdash; {now}</footer>

<!-- ── Drill-down modal ── -->
<div id="modal-overlay" onclick="closeOnBg(event)">
  <div id="modal">
    <div id="modal-header">
      <div>
        <div id="modal-title"></div>
        <div id="modal-count"></div>
      </div>
      <button id="modal-close" onclick="closeModal()">&#10005;</button>
    </div>
    <input id="modal-search" type="text" placeholder="&#128269;  Filter by hostname, IP or platform…"
           oninput="filterTable(this.value)" />
    <div id="modal-body"></div>
  </div>
</div>

<script>
const DATA = {js_blob};

const EXTRA_COLS = {{
  am_realtime:   ['config'],
  am_scheduled:  ['config'],
  am_manual:     ['config'],
  wr_enabled:    ['security_level'],
  ac_enabled:    ['mode'],
  im_rules:      ['rule_count'],
  li_rules:      ['rule_count'],
  fw_rules:      ['rule_count'],
}};

let _currentRows = [];

function openModal(key, label) {{
  const rows = DATA[key] || [];
  _currentRows = rows;
  document.getElementById('modal-title').textContent = label;
  document.getElementById('modal-search').value = '';
  renderTable(rows);
  document.getElementById('modal-overlay').classList.add('open');
  document.getElementById('modal-search').focus();
  document.onkeydown = e => {{ if (e.key === 'Escape') closeModal(); }};
}}

function renderTable(rows) {{
  document.getElementById('modal-count').textContent = rows.length + ' device(s)';
  const body = document.getElementById('modal-body');
  if (!rows.length) {{
    body.innerHTML = '<div id="no-results">No devices found.</div>';
    return;
  }}
  const key   = Object.keys(DATA).find(k => DATA[k] === _currentRows) || '';
  const extra = EXTRA_COLS[key] || [];
  const allCols = ['hostname','ip','platform', ...extra];
  const headers = allCols.map(c => `<th>${{c.replace('_',' ').toUpperCase()}}</th>`).join('');
  const rowsHtml = rows.map(r =>
    '<tr>' + allCols.map(c => `<td>${{r[c] ?? ''}}</td>`).join('') + '</tr>'
  ).join('');
  body.innerHTML = `<table><thead><tr>${{headers}}</tr></thead><tbody>${{rowsHtml}}</tbody></table>`;
}}

function filterTable(q) {{
  q = q.toLowerCase();
  const filtered = _currentRows.filter(r =>
    (r.hostname||'').toLowerCase().includes(q) ||
    (r.ip||'').toLowerCase().includes(q) ||
    (r.platform||'').toLowerCase().includes(q)
  );
  renderTable(filtered);
}}

function closeModal() {{
  document.getElementById('modal-overlay').classList.remove('open');
  document.onkeydown = null;
}}
function closeOnBg(e) {{
  if (e.target === document.getElementById('modal-overlay')) closeModal();
}}

// ── Module filter ──
function toggleSection(id, show) {{
  // Toggle the full module section card
  const el = document.getElementById(id);
  if (el) el.classList.toggle('hidden', !show);

  // Toggle matching rows/cards inside the Best Practice compliance section
  document.querySelectorAll(`[data-sec="${{id}}"]`).forEach(node => {{
    node.style.display = show ? '' : 'none';
  }});
}}

function setAll(show) {{
  const checkboxes = document.querySelectorAll('#filter-bar input[type=checkbox]');
  checkboxes.forEach(cb => {{
    cb.checked = show;
    const sectionId = cb.getAttribute('onchange').match(/'([^']+)'/)[1];
    toggleSection(sectionId, show);
  }});
}}

// Toggle compliance fail-detail rows
function toggleDetail(row) {{
  let next = row.nextElementSibling;
  while (next && next.classList.contains('fail-detail')) {{
    next.classList.toggle('open');
    next = next.nextElementSibling;
  }}
  const arrow = row.querySelector('td:last-child');
  if (arrow) arrow.textContent = arrow.textContent.includes('▶') ? '▼ collapse' : '▶ expand';
}}
</script>

</body>
</html>'''


def main():
    print('Loading recommendation files...')
    checks = load_recommendations()
    print(f'Loaded {len(checks)} checks from {REC_DIR}')

    print('Fetching computers...')
    computers = get_all_computers()
    print(f'Found {len(computers)} computers. Analysing...')

    stats = analyze(computers, checks)

    html = build_html(stats)
    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        f.write(html)

    # Print compliance summary to terminal
    comp = stats['compliance']
    if comp['by_module']:
        print('\n── Best Practice Compliance ──────────────────────────')
        for mod, mv in sorted(comp['by_module'].items()):
            bar = '█' * int(mv['score'] / 5)
            print(f'  {mod:<30} {mv["score"]:5.1f}%  {bar}  ({mv["passed"]}/{mv["total"]})')
        all_t = sum(v['total']  for v in comp['by_module'].values())
        all_p = sum(v['passed'] for v in comp['by_module'].values())
        ov    = round(100 * all_p / all_t, 1) if all_t else 0
        print(f'\n  Overall: {ov}%  ({all_p}/{all_t} checks passed)')

    print(f'\nReport saved to: {OUTPUT_FILE}')


if __name__ == '__main__':
    main()
