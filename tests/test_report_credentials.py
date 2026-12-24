"""Reports hide the credentials that `analysis.log` hides: one rule set, `diagnostics.redact_credentials`.

The report kept its own shorter list, so `token=...`, `Authorization: Basic ...`, `Cookie: ...` and bare AWS, GitHub,
Slack, SAS and JWT values reached a report although the log redactor removes them. The same rules must not eat a report's
own subject: decompiled code (`token = OpenProcessToken(...)`, `if (secret == 0)`) and sentences about tokens and cookies.
Every secret is synthetic. Hermetic."""
from __future__ import annotations

import json
import random
import time

import pytest
from test_redaction_coverage import HOSTILE, MEGABYTE, ORDINARY, SHAPES

from patchtrace.diagnostics import redact_credentials, redact_log
from patchtrace.reports import _clean, _redact, _Verbatim, export_project
from patchtrace.sample import create_sample

GITHUB = 'gh' + 'p_0123456789abcdefghijABCDEFGHIJ012345'
AWS = 'AKIA' + 'IOSFODNN7EXAMPLE'
# id: (text, secret fragments). Forms the log redactor covers that are not in its SHAPES table, and report forms.
FORMS = {
    'token': (f'seen token={GITHUB} there', (GITHUB, '0123456789abcdef')),
    'token-plain': ('seen token=cvplaintokenvalue there', ('cvplaintokenvalue',)),
    'token-named': ('authToken=cvplaintokenvalue there', ('cvplaintokenvalue',)),
    'token-long': ('token: cv8d2f6a1c4e90b37788 there', ('cv8d2f6a1c4e90b37788',)),
    'token-quoted': ('{"token": "cv tok 91e4"}', ('cv tok', '91e4')),
    'basic': ('Authorization: Basic Y3Y6cGFzc3dvcmQ= there', ('Y3Y6cGFzc3dvcmQ',)),
    'bearer': ('Authorization: Bearer cvbearer8d2f6a1c there', ('cvbearer8d2f6a1c',)),
    'bearer-bare': ('sent bearer cvbearer8d2f6a1c there', ('cvbearer8d2f6a1c',)),
    'apikey-scheme': ('Authorization: ApiKey cv123def456 there', ('cv123def456',)),
    'digest': ('Authorization: Digest username="cvbob", response="6629fae49393a05397450978507c4ef1"',
               ('cvbob', '6629fae49393a053')),
    'auth-json': ('{"Authorization": "Basic Y3Y6cGFzc3dvcmQ="}', ('Y3Y6cGFzc3dvcmQ',)),
    'cookie': ('Cookie: session=cvabcdef0123456789 there', ('cvabcdef0123456789',)),
    'aws': (f'key {AWS} there', (AWS,)),
    'aws-secret': ('aws_secret_access_key = cvJalrXUtnFEMI/K7MDENG/bPxRfiCY there', ('cvJalrXUtnFEMI', 'K7MDENG')),
    'client-secret': ('client_secret=cvs3cr3tvalue there', ('cvs3cr3tvalue',)),
    'password': ('password=cvhunter2 there', ('cvhunter2',)),
    'password-colon': ('Password: cvhunter2 there', ('cvhunter2',)),
    'password-quoted': ('password = "cv hunter two" there', ('cv hunter', 'two')),
    'password-open': ('password="cvhunter2', ('cvhunter2',)),
    'password-comma': ('password=cvhunt,er2x there', ('cvhunt', 'er2x')),
    'api-key': ('x-api-key: cvnvd5e1c8a3f7b2 there', ('cvnvd5e1c8a3f7b2',)),
    'sk': ('sk-cvabcdef0123456789 there', ('cvabcdef0123456789',)),
    'url': ('https://cvanalyst:cvUrlPw7d3f@mirror.invalid/x there', ('cvanalyst', 'cvUrlPw7d3f')),
    'url-token': ('https://cvUrlTok7d3f@mirror.invalid/x there', ('cvUrlTok7d3f',)),
    'proxy': ('socks5://cvanalyst:cvUrlPw7d3f@mirror.invalid:1080 there', ('cvUrlPw7d3f',)),
}
ALL = {**{f'log-{name}': (line, secrets) for name, (line, secrets, _kept) in SHAPES.items()}, **FORMS}

# Decompiled code and evidence text, exactly as it must come out: the names say token or secret, the values are code.
CODE = ['token = OpenProcessToken(hProc,8,&local_18);', 'if (secret == 0) {', 'if (password != NULL) goto LAB_1800;',
        'password = param_2;', 'secret = *(int *)(param_1 + 8);', 'case secret: return 1;', 'local_token=param_1;',
        'token: puVar1 = local_20;', 'access_token = (HANDLE)0x0;', 'LEA RCX,[RBP + password=>local_28]',
        'swprintf(buf,L"password=%s&token=%s",a,b);', 'wcscat(url,L"token=",L"abc");', "if (password[0] == 'a')",
        'L"--token " + value', 'hToken=param_1;', 'fmt = "Authorization: Bearer %s";', '__security_cookie: DAT_18',
        's_Cookie:_%s_180012340', 'puts("http://%s:%s@%s/");', 'x = a /b; // c:/foo http://h/p',
        'bearer = GetBearer(ctx);', '"Invalid password: access denied"']
CODE_SECRETS = {'password="cvhunter2";': 'cvhunter2', 'password = L"cvhunter2";': 'cvhunter2',
                "{'password': 'cvhunter2'}": 'cvhunter2', 'if (password == "cvhunter2")': 'cvhunter2',
                'x = "password=cvhunter2";': 'cvhunter2', 'x = "password: cvswordfish";': 'cvswordfish',
                f'token = "{GITHUB}";': GITHUB, 'token = "cvhunter2";': 'cvhunter2', f'x = "{AWS}";': AWS,
                'u = "https://cvanalyst:cvUrlPw7d3f@mirror.invalid/x";': 'cvUrlPw7d3f',
                'h = "Authorization: Basic Y3Y6cGFzc3dvcmQ=";': 'Y3Y6cGFzc3dvcmQ',
                'h = "Cookie: sid=cv0a1b2c3d";': 'cv0a1b2c3d', 'b = "bearer cvbearer8d2f6a1c";': 'cvbearer8d2f6a1c'}
# Sentences an analyst writes about a patch. The log rule for a header hides the rest of the line; a report must not.
PROSE = ['Missing stack cookie: the patched function adds a check before it returns.',
         'Missing authorization: the older build never checks SeDebugPrivilege before the copy.',
         'The access token: the process token is duplicated before CVE-2024-12345 was fixed.',
         'token = OpenProcessToken(hProc, 8, &h); the handle leaks.', 'if (secret == 0) the branch is skipped',
         'The newer build validates bearer tokens and cookies.', 'token = 0x3e7 is the system logon session',
         'Authorization: see CVE-2024-12345 and KB5034441 for the vendor text.',
         'The secret is compared with ==; the password is not logged.', 'security cookie: __security_check_cookie']


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


@pytest.mark.parametrize(('line', 'secrets'), ALL.values(), ids=ALL)
def test_every_credential_form_is_hidden_in_report_prose_and_in_the_log(line, secrets):
    written = _redact(f'before\n{line}\nafter')
    assert [s for s in secrets if s in written] == [] and 'REDACTED]' in written
    assert written.startswith('before\n') and written.endswith('\nafter')
    assert [s for s in secrets if s in redact_log(line)] == [] or line.startswith('password=')  # the log's own limits
    assert _redact(written) == written


@pytest.mark.parametrize('line', [line for line, _ in FORMS.values() if line.endswith(' there')])
def test_the_words_around_a_credential_stay(line):
    assert _redact(line).endswith(' there')


@pytest.mark.parametrize('line', CODE)
def test_code_that_only_names_a_credential_stays_byte_for_byte(line):
    assert _clean(_Verbatim(line)) == line


@pytest.mark.parametrize(('line', 'secret'), CODE_SECRETS.items())
def test_a_credential_literal_in_code_is_hidden(line, secret):
    written = _clean(_Verbatim(line))
    assert secret not in written and '[REDACTED]' in written


@pytest.mark.parametrize('line', PROSE)
def test_a_sentence_about_tokens_and_cookies_stays(line):
    assert _redact(line) == line


@pytest.mark.parametrize('text', [t for t in ORDINARY.values()], ids=list(ORDINARY))
def test_ordinary_log_text_stays_in_a_report_too(text):
    assert redact_credentials(text, '[REDACTED]', style='prose') == text


def test_redact_log_is_the_shared_function_with_its_own_marker():
    for line, _ in ALL.values():
        assert redact_log(line) == redact_credentials(line)


def test_the_marker_is_the_one_the_report_counts(tmp_path):
    with create_sample(tmp_path / 'p') as service:
        match = service.project.matches[0]
        for line, _ in FORMS.values():
            service.annotate(match.id, line)
        out = tmp_path / 'r.json'
        service.export_report('json', out, report_version=2)
    data = json.loads(out.read_text(encoding='utf-8'))
    texts = '\n'.join(a['text'] for a in data['annotations'])
    assert [s for _, secrets in FORMS.values() for s in secrets if s in texts] == []
    counted = data['redaction']['rules_applied']
    assert counted['credential'] == texts.count('[REDACTED]') and counted['credential'] >= len(FORMS) - 3
    assert counted['credential-url'] == 3


def test_included_code_keeps_calls_and_loses_literals_in_every_format(tmp_path):
    with create_sample(tmp_path / 'p') as service:
        match = next(m for m in service.project.matches if m.older and m.newer)
        match.older[0].code = 'token = OpenProcessToken(hProc,8);\nx = "password=cvhunter2";'
        match.newer[0].assembly = f'LEA RCX,[RBP + password=>local_28]\nDB "{AWS}"'
        for fmt in ('json', 'md', 'html'):
            for version in (1, 2):
                out = tmp_path / f'r{version}.{fmt}'
                export_project(service.project, fmt, out, include_code=True, report_version=version)
                written = out.read_text(encoding='utf-8')
                assert 'cvhunter2' not in written and AWS not in written
                assert 'OpenProcessToken' in written and 'RBP' in written


@pytest.mark.parametrize('style', ['log', 'prose', 'code'])
def test_hostile_text_is_redacted_in_linear_time(style):
    """A quarter MiB per input: a quadratic rule needs minutes here, a linear one milliseconds."""
    rng = random.Random(7)
    units = [part for case in HOSTILE.values() for part in case if part]
    mixed = ''.join(rng.choice(units) for _ in range(MEGABYTE // 16))[:MEGABYTE // 4]
    for head, unit in [*HOSTILE.values(), ('', 'authorization: basic '), ('authorization: x', ' '), ('', 'bearer a'),
                       ('Cookie: ', 'a=b; '), ('Cookie: ', 'a='), ('token=', 'a,'), ('password: ', 'a('), ('', mixed)]:
        text = (head + unit * (MEGABYTE // 4 // len(unit) + 1))[:MEGABYTE // 4]
        began = time.perf_counter()
        redact_credentials(text, '[REDACTED]', style=style)
        assert time.perf_counter() - began < 4.0, (head, unit[:20])
