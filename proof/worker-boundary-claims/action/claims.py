import base64
import binascii
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class ProofError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


FIELDS = ('repository', 'repository_id', 'repository_owner', 'repository_owner_id',
          'ref', 'environment', 'job_workflow_ref', 'aud')
LIMIT = 65536


def runtime_host(url):
    if not isinstance(url, str) or any(not 33 <= ord(char) <= 126 for char in url):
        raise ProofError('Invalid GitHub runtime endpoint')
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname
    if (parts.scheme != 'https' or not host or parts.netloc != host or '#' in url or not parts.path
            or len(host) > 253
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.actions\.githubusercontent\.com', host)):
        raise ProofError('Invalid GitHub runtime endpoint')
    if any(key.lower() == 'audience' for key, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)):
        raise ProofError('Unexpected audience in OIDC request endpoint')
    return host


def request_token(url, bearer, audience, allowed_host):
    try:
        parts = urllib.parse.urlsplit(url)
        if (parts.scheme != 'https' or parts.hostname != allowed_host or not re.fullmatch(r'[a-z0-9-]+(?:\.[a-z0-9-]+)*\.actions\.githubusercontent\.com', allowed_host)
                or parts.username is not None or parts.password is not None
                or parts.port not in (None, 443) or parts.fragment or not parts.path):
            raise ProofError('Invalid GitHub OIDC request endpoint')
        query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        if any(key.lower() == 'audience' for key, _ in query):
            raise ProofError('Unexpected audience in OIDC request endpoint')
        query.append(('audience', audience))
        request_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                                urllib.parse.urlencode(query), ''))
        request = urllib.request.Request(request_url, headers={'Authorization': 'Bearer ' + bearer})
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=20) as response:
            body = response.read(LIMIT + 1)
        if len(body) > LIMIT:
            raise ProofError('OIDC response exceeds its size limit')
        value = json.loads(body)['value']
        if not isinstance(value, str) or not value or len(value) > LIMIT:
            raise ProofError('Invalid OIDC response')
        return value
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
        raise ProofError('Could not obtain a GitHub OIDC token') from None


def token_claims(token):
    try:
        parts = token.split('.')
        if len(parts) != 3 or len(token) > LIMIT:
            raise ValueError()
        payload = base64.b64decode(parts[1] + '=' * (-len(parts[1]) % 4), altchars=b'-_', validate=True)
        parsed = json.loads(payload)
        if not isinstance(parsed, dict):
            raise TypeError()
        return parsed
    except (ValueError, TypeError, UnicodeDecodeError, binascii.Error):
        raise ProofError('OIDC token payload cannot be read') from None


def validated_report(report, expected, workflow_path):
    if not isinstance(report, dict):
        raise ProofError('Invalid claims report')
    workflow_ref = report.get('job_workflow_ref')
    if not isinstance(workflow_ref, str) or not re.fullmatch(re.escape(workflow_path) + r'@[0-9a-f]{40}', workflow_ref):
        raise ProofError('Claims do not match the trusted configuration')
    if not any(all(isinstance(report.get(key), str) and report[key] == row.get(key)
                       for key in FIELDS if key != 'job_workflow_ref') for row in expected):
        raise ProofError('Claims do not match the trusted configuration')
    return {key: report[key] for key in FIELDS}


def compare_claims(token, expected, workflow_path):
    payload = token_claims(token)
    patterns = {
        'repository': r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',
        'repository_id': r'[0-9]{1,20}',
        'repository_owner': r'[A-Za-z0-9_.-]{1,100}',
        'repository_owner_id': r'[0-9]{1,20}',
        'ref': r'refs/[A-Za-z0-9_./-]{1,160}',
        'environment': r'[A-Za-z0-9_.-]{1,100}',
        'aud': r'[A-Za-z0-9_.-]{1,100}',
        'job_workflow_ref': r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}/\.github/workflows/[A-Za-z0-9_.-]{1,100}@[0-9a-f]{40}',
    }
    report = {key: value if isinstance(value := payload.get(key), str) and re.fullmatch(pattern, value) else None
              for key, pattern in patterns.items()}
    print(json.dumps(report, sort_keys=True))
    if payload.get('iss') != 'https://token.actions.githubusercontent.com':
        raise ProofError('Claims do not match the trusted configuration')
    validated_report(report, expected, workflow_path)


def verify_report(report, expected, workflow_path, expected_workflow_ref):
    result = validated_report(report, expected, workflow_path)
    if result['job_workflow_ref'] != expected_workflow_ref:
        raise ProofError('Workflow revision differs from the independently pinned revision')


def validate_publication(root):
    policy = json.loads((root / 'action' / 'expected.json').read_text(encoding='utf-8'))
    workflow = (root / 'templates' / 'claims-proof.yml').read_text(encoding='utf-8')
    caller = (root / 'templates' / 'caller.yml').read_text(encoding='utf-8')
    rows = policy['callers']
    if len(rows) != 1:
        raise ProofError('Exactly one caller must be allowed')
    row = rows[0]
    identity = r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+'
    if (not re.fullmatch(identity, row['repository'])
            or row['repository'].split('/')[0] != row['repository_owner']
            or any(not re.fullmatch(r'[0-9]{1,20}', row[k]) or row[k] in ('0', '12345', '12346', '67890')
                   for k in ('repository_id', 'repository_owner_id'))
            or not re.fullmatch(r'refs/heads/[A-Za-z0-9_][A-Za-z0-9_./-]{0,149}', row['ref'])
            or '..' in row['ref'] or row['ref'].endswith('.')
            or any(not part or part.startswith('.') or part.endswith('.lock')
                   for part in row['ref'][len('refs/heads/'):].split('/'))
            or row['environment'] != 'proof'
            or row['aud'] != 'synthetic-worker-boundary-proof'
            or 'example' in row['repository'].lower()):
        raise ProofError('Synthetic caller policy is incomplete')
    path = policy['workflow_path']
    match = re.fullmatch(r'(' + identity + r')/\.github/workflows/claims-proof\.yml', path)
    if not match or 'example' in path.lower():
        raise ProofError('Trusted workflow path is incomplete')
    expected_paths = (match.group(1) + '/proof/worker-boundary-claims/action', path)
    for text, expected_path in zip((workflow, caller), expected_paths, strict=True):
        refs = re.findall(r'^\s*uses:\s*(\S+)\s*$', text, re.MULTILINE)
        if len(refs) != 1:
            raise ProofError('Workflow template must contain one pinned reference')
        reference = re.fullmatch(re.escape(expected_path) + r'@([0-9a-f]{40})', refs[0])
        if not reference or any(reference.group(1) == reference.group(1)[:n] * (40 // n) for n in (1, 2, 4, 5, 8, 10, 20)):
            raise ProofError('Workflow template reference is incomplete')


def main():
    try:
        if sys.argv[1:] == ['--runtime-host']:
            print(runtime_host(os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']))
            return 0
        policy_path = Path(__file__).with_name('expected.json')
        policy = json.loads(policy_path.read_text(encoding='utf-8'))
        if sys.argv[1:] == ['--validate-publication']:
            validate_publication(Path(__file__).resolve().parents[1])
            print('Publication configuration is complete')
        elif sys.argv[1:] == []:
            expected = policy['callers']
            audiences = {item['aud'] for item in expected}
            if len(expected) != 1 or len(audiences) != 1:
                raise ProofError('Trusted configuration has an invalid audience')
            url = os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']
            host = runtime_host(url)
            token = request_token(url, os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN'], audiences.pop(), host)
            compare_claims(token, expected, policy['workflow_path'])
        elif len(sys.argv) == 4 and sys.argv[1] == '--verify-report':
            with open(sys.argv[2], encoding='utf-8') as report_file:
                report = json.load(report_file)
            verify_report(report, policy['callers'], policy['workflow_path'], sys.argv[3])
            print('Report matches the independently pinned workflow revision')
        else:
            raise ProofError('Use --verify-report REPORT EXPECTED_WORKFLOW_REF for local verification')
    except Exception:  # noqa: BLE001 - client exceptions may contain credentials.
        print('Claims proof failed; check the trusted configuration and runtime inputs.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
