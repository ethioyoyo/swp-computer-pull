import json
import sys
import os
import requests
from collections import defaultdict
from datetime import datetime
import csv


BASE_URL = 'https://app.deepsecurity.trendmicro.com/api'
# API KEY NEEDS TO BE IMPORTED AS A VAR ENV
API_KEY  = os.getenv('DSA_TOKEN')

if not API_KEY:
    sys.exit('DSA_TOKEN env var is not set')

HEADERS = {
    'api-secret-key': API_KEY,
    'api-version': 'v1',
    'content-type': 'application/json'
}

# overrides=false -> full effective settings (inherited + overridden)
# overrides=true  -> only the settings changed on each policy itself
PARAMS = {'overrides': 'false'}

# IPS rule identifiers to check (as shown in the console, not internal API IDs)
TARGET_RULES = ['1012872', '1012861']


def find_ips_rule(identifier):
    """Look up an IPS rule by its Trend identifier; returns the rule dict or None."""
    body = {'searchCriteria': [{'fieldName': 'identifier', 'stringTest': 'equal', 'stringValue': identifier}]}
    resp = requests.post(f'{BASE_URL}/intrusionpreventionrules/search', headers=HEADERS, json=body, timeout=60)
    if not resp.ok:
        print(f'Error searching IPS rule {identifier}: {resp.status_code} - {resp.text}')
        return None
    rules = resp.json().get('intrusionPreventionRules', [])
    return rules[0] if rules else None


# Resolve rule identifiers -> internal IDs once
rule_map = {}
for ident in TARGET_RULES:
    rule = find_ips_rule(ident)
    if rule:
        rule_map[ident] = rule
        print(f"Rule {ident} -> internal ID {rule['ID']} | {rule.get('name')}")
    else:
        print(f'Rule {ident} not found in the IPS rule catalogue (rule update may be missing)')
print('-' * 60)

policy_cache = {}

r = requests.get(f'{BASE_URL}/computers', headers=HEADERS, params=PARAMS, timeout=60)

if r.ok:
    computers = r.json()
    tap_computers = []
    total_computers = len(computers.get('computers', []))
    rule_hits = {ident: 0 for ident in TARGET_RULES}

    for computer in computers.get('computers', []):
        network_engine_mode = computer.get('computerSettings', {}).get('firewallSettingNetworkEngineMode', {}).get('value')
        if network_engine_mode == 'Tap':
            computer_id = computer['ID']
            computer_name = computer.get('hostName')
            engine_mode = network_engine_mode
            platform = computer.get('platform', 'Unknown')
            policy_id = computer.get('policyID')

            # Policy name (cached so each policy is fetched once)
            if policy_id not in policy_cache:
                r_policy = requests.get(f'{BASE_URL}/policies/{policy_id}', headers=HEADERS, timeout=60)
                if r_policy.ok:
                    policy_cache[policy_id] = r_policy.json().get('name', 'Unknown')
                else:
                    policy_cache[policy_id] = 'Unknown'
                    print(f'Error fetching policy {policy_id}: {r_policy.status_code} - {r_policy.text}')
            policy_name = policy_cache[policy_id]

            ips = computer.get('intrusionPrevention') or {}
            ips_state = ips.get('state', 'Unknown')
            assigned_ids = set(ips.get('ruleIDs') or [])

            row = {
                'ID': computer_id,
                'HostName': computer_name,
                'Platform': platform,
                'PolicyName': policy_name,
                'EngineMode': engine_mode,
                'IPS_State': ips_state,
            }

            rule_status = []
            for ident in TARGET_RULES:
                rule = rule_map.get(ident)
                if rule and rule['ID'] in assigned_ids:
                    # Effective rule settings on this computer (includes overrides)
                    r_rule = requests.get(
                        f"{BASE_URL}/computers/{computer_id}/intrusionprevention/rules/{rule['ID']}",
                        headers=HEADERS, params={'overrides': 'false'}, timeout=60)
                    detect_only = r_rule.json().get('detectOnly') if r_rule.ok else rule.get('detectOnly')
                    mode = 'Detect' if detect_only else 'Prevent'
                    row[f'{ident}_Assigned'] = 'Yes'
                    row[f'{ident}_Mode'] = mode
                    rule_hits[ident] += 1
                else:
                    row[f'{ident}_Assigned'] = 'No'
                    row[f'{ident}_Mode'] = 'N/A'
                rule_status.append(f"{ident}: {row[f'{ident}_Assigned']}/{row[f'{ident}_Mode']}")

            tap_computers.append(row)
            print(f"[{computer_id}] {computer_name} | {platform} | Policy: {policy_name} | "
                  f"Engine: {engine_mode} | IPS: {ips_state} | " + ' | '.join(rule_status))

    # Write CSV
    fieldnames = ['ID', 'HostName', 'Platform', 'PolicyName', 'EngineMode', 'IPS_State']
    for ident in TARGET_RULES:
        fieldnames += [f'{ident}_Assigned', f'{ident}_Mode']

    csv_file = f"tap_mode_computers_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    with open(csv_file, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(tap_computers)

    print('-' * 60)
    print(f'Total computers checked : {total_computers}')
    print(f'Total in Tap mode       : {len(tap_computers)}')
    for ident in TARGET_RULES:
        print(f'Rule {ident} assigned on : {rule_hits[ident]} of {len(tap_computers)} Tap-mode computer(s)')
    print(f'CSV saved to            : {os.path.abspath(csv_file)}')
else:
    print(f'Error {r.status_code}: {r.text}')
