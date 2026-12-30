"""Reports hide the credentials that `analysis.log` hides: one rule set, `diagnostics.redact_credentials`.

The report kept its own shorter list, so `token=...`, `Authorization: Basic ...`, `Cookie: ...` and bare AWS, GitHub,
Slack, SAS and JWT values reached a report although the log redactor removes them. The same rules must not eat a report's
own subject: decompiled code (`token = OpenProcessToken(...)`, `if (secret == 0)`) and sentences about tokens and cookies.
Every secret is synthetic. Hermetic."""
from __future__ import annotations

import itertools
import json
import random
import re

import pytest
from linear_support import assert_linear
from test_redaction_coverage import HOSTILE, MEGABYTE, ORDINARY, SHAPES

from patchtrace.diagnostics import (
    _AUTH_HEADER,
    _COOKIE_HEADER,
    _replacements,
    redact_credentials,
    redact_log,
)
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
        'bearer = GetBearer(ctx);', '"Invalid password: access denied"',
        'if (password==local_18) {', 'while (token==0) {', 'password = hunter2;', 'secret = key1 ^ key2;',
        'secret = 0;',
        'password = pwBuffer +', 'token = std::move(other);', 'uint token : 4;', 'x = c ? password : other2;',
        'CMP dword ptr [RCX + token],0x2', 'LEA RAX,[secret=>DAT_180012340]', 's = "password=";',
        'printf("token: %d\\n",x);',
        'printf("password=%s\\n",local_18);', 'strcat(s,"Cookie: sid=");',
        'strcat(s,"Authorization: Bearer ");',
        "secret = 'a';", 'authorization = param_1;', 'authorization: iVar1 = 0;',
        'if (token == uVar3) return 2;', 'if (--token == 0) goto LAB_1800;', 'while (--token==0) {',
        'password: puts("again");', 'password = (char *)malloc(0x20);',
        'h = "Authorization: Token token=\\"%s\\"";']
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
         'The secret is compared with ==; the password is not logged.',
         'security cookie: __security_check_cookie',
         'Missing authorization: FUN_140001234 copies the buffer first.',
         'token = 0 and token: NULL are both accepted',
         'secret = BCryptGenRandom(hAlg, buf, 16, 0); is new',
         'secret == NULL is checked, token == 0x20 is not',
         'The bearer token is validated twice.', 'bearer authentication, then bearer tokens.',
         'the format is "password=%s"',
         'prints password=%s&token=%s', 'the string "password=" is checked by "strstr"',
         "the string 'password=' is checked, 'x' is not",
         'cookie: the value is random']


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


# Each of these reached a report, although the rules before A-7 or the log rules hide it.
LEAKED = ['password: hunter2 (prod VPN)', 'password=Winter(2024)', 'api_key=9f8e7d6c5b4a (test)',
          'secret: s3cr3t (rotated)',
          'access_token=ya29a0AfH6S (expires soon)', 'password: %Summer2024!', 'password==hunter2',
          'Authorization: Bearer token-abcdef123456', 'sent bearer key-0123456789abcdef',
          'Cookie: session="abc123def456"',
          'Cookie: a=b, c=9f8e7d6c5b4a', 'token: hunter2', 'Authorization: hunter2',
          'Authorization: Bearer "abc 123"',
          "Set-Cookie: sid='abc123'; Path=/", r'{\"password\": \"hunter2\"}',
          'Authorization: Token token="abc123"',
          'secret=s3cr3t(old)', 'token = hunter2 is the default', '--password %Summer2024!',
          'password := hunter2',
          "'password' => 'hunter2'", 'x-api-key=>9f8e7d6c5b4a', 'Authorization: Bearer %YWJjMTIz',
          'Authorization: Custom xhunter2x', 'password:**hunter2**', r'secret="a\"hunter2"',
          "password=' hunter2'", 'access_token = Bearer abc123',
          'password=x;Bearer abc123', 'Cookie: abcdef01234',
          # A flag with a separator: the rule for `--password x` took the sign for the value.
          '--password = hunter2', '--api-key : 9f8e7d6c5b4a', '--token => hunter2', '--db-password = "a hunter2"',
          '--passwd = hunter2', '--passwd=hunter2', '--token : hunter2 is the default', '--token = 01234',
          'password = (hunter2', 'password ==hunter2', 'Authorization: Basic abc123;--api-key hunter2',
          "'password='hunter2"]
SECRET_PART = re.compile(r'hunter2|2024|9f8e|s3cr3t|ya29|abcdef|01234|abc ?123|YWJj')


@pytest.mark.parametrize('text', LEAKED)
@pytest.mark.parametrize(('before', 'after', 'code'),
                         [('', '', False), ('the note says ', ' and more', False), ('// ', '', True),
                                                       ('x = foo(1); /* ', ' */', True), ('', '', True)])
def test_a_credential_with_a_remark_or_in_quotes_is_hidden(text, before, after, code):
    written = _clean((_Verbatim if code else str)(before + text + after))
    assert not SECRET_PART.search(written) and written.startswith(before) and '[REDACTED]' in written, written


# --- generated credentials ------------------------------------------------------------------------------
LABELS = ['password', 'Password', 'api_key', 'x-api-key', 'APIKEY', 'secret', 'client_secret', 'secret_key',
          'access_token', 'token',
          'authToken', 'aws_secret_access_key', 'accessKey', 'authorization', 'Authorization',
          '--password', '--token', '--api-key', '--db-password', '--access-token', '--client-secret', '--passwd']
SEPARATORS = ['=', ': ', ':', ' = ', ' : ', '="', "='", ': "', '": "', "': '", '=>', ' => "', ':=', ' := ',
              '==', '=  ', ' =', '\t=\t', ' => ', ' :"', "  =  '"]
SECRETS = ['hunter2', 'Winter(2024)', '%Summer2024!', 'token-abcdef123456', 'key-0123456789abcdef', 's3cr3t',
           'p4ss(w)ord', '9f8e7d6c5b4a',
           '%YWJj9', 'a1b2==', '(2hard)', '@dm1n', '-9x-', 'Ab.c-1_d', '!Q2w', '$1abc', '&1abc', '1', '*2x',
           '#3']
REMARKS = ['', ' (prod VPN)', ' (2024)', ' there', '.', '; then', ', then', ' - prod', ' # old',
           '\nnext line', ' [old]', ' | x', '!', ')']
HEADERS = [('Authorization: Bearer ', ''), ('authorization: basic ', ''), ('Authorization: Bearer "', '"'),
           ('sent bearer ', ''),
           ('"Authorization": "Token ', '"'), ('Authorization: ApiKey ', ''), ('Cookie: sid=', ''),
           ('Cookie: sid="', '"'),
           ("Set-Cookie: sid='", "'"), ('Cookie: a=b; sid=', ''), ('Cookie: a=b, sid=', ''),
           ('Cookie: a="b"; sid="', '"')]
WRAPPERS = [('', '', False), ('the note says ', '', False), ('(', '', False),
            ('first line\n', '\nlast', False), ('', '', True),
            ('x = "', '";', True), ('// ', '', True), ('/* ', ' */', True), ('foo(a,"', '",b);', True)]


def generated(rng: random.Random) -> tuple[str, str, str, bool, str]:
    """Text before, label with secret, text after, code or prose, the secret."""
    before, after, code = rng.choice(WRAPPERS)
    secret, remark = rng.choice(SECRETS), rng.choice(REMARKS)
    if rng.random() < .3:
        head, tail = rng.choice(HEADERS)
        if head.endswith(('bearer ', 'Bearer ', 'basic ')) and secret[0] in '(&!$#*@':
            secret = 'x' + secret  # no scheme has these
        return before, head + secret + tail, remark + after, code, secret
    label, separator = rng.choice(LABELS), rng.choice(SEPARATORS)
    closing = separator[-1] if separator[-1] in '"\'' else ''
    return before, label + separator + secret + closing, remark + after, code, secret


@pytest.mark.parametrize('text, expected', [
    ('Seen in lsass: secret=bearer the, token=q1w2e3 now', 'Seen in lsass: secret=bearer the, token=[X] now'),
    ('Seen in lsass: secret= bearer, password=hunter2 now', 'Seen in lsass: secret= bearer, [X] now'),
    # Behind an earlier value too, whatever kind it has.
    ('password=hunter2 fails.\nThe reader now checks the length.\nThe secret: bearer auth is new.',
     '[X] fails.\nThe reader now checks the length.\nThe secret: bearer auth is new.'),
    ('password=hunter2 is used in the lookup, secret=bearer the, token=q1w2 now',
     '[X] is used in the lookup, secret=bearer the, token=[X] now'),
    ('api_key: "a1b2" goes first and it sends "Authorization: Bearer" to the host',
     '[X] goes first and it sends "Authorization: Bearer" to the host'),
    ('token=q1w2 then password = bearer', 'token=[X] then password = bearer'),
    ('password=a1;secret=bearer the', '[X]bearer the'),  # one value: the second label lies in it
])
def test_text_before_a_label_that_only_names_a_bearer_stays(text, expected):
    """It went without a marker, so a reader could not see that the report left something out."""
    assert redact_credentials(text, '[X]', style='prose') == expected


@pytest.mark.parametrize('style', ['prose', 'code'])
@pytest.mark.parametrize('before', ['', 'password=x1; ', 'see api_key: "a1b2"\n', 'Authorization: Basic x1y2, '])
def test_a_bearer_behind_a_label_that_has_only_a_bearer_is_hidden(before, style):
    """The first `bearer` takes the next label as its value. The second one still counts."""
    labels = ('password=', '"token": ', 'token=', 'token = ', 'secret: ', 'access_token=')
    for first, space, second, scheme in itertools.product(labels, (' ', '\n', '\n ', '\r\n    '), labels,
                                                          ('bearer ', 'Bearer ', 'bearer bearer ')):
        text = f'{before}{first}bearer{space}{second}{scheme}S1760795qz0123456789 now'
        written = redact_credentials(text, '[X]', style=style)
        assert 'S1760795' not in written and '[X]' in written and written.endswith(' now'), (text, written)
        text = f'{before}{first}bearer{space}' + f'{second}{scheme.strip()}{space}' * 3 + 'S1760795qz0123456789 now'
        assert 'S1760795' not in redact_credentials(text, '[X]', style=style), text


def test_no_generated_credential_stays_and_the_text_around_it_does():
    """Every secret has a digit. The rule: nothing of it stays, whatever follows it, in prose and in code,
    unless code outside a literal and a comment reads as a C statement."""
    rng = random.Random(20261224)
    for number in range(30_000):
        before, middle, after, code, secret = generated(rng)
        if before[-1:] == '"' and '"' in middle:
            middle = middle.replace('"', '\\"')  # as a literal writes it
        text = before + middle + after
        if code and before == '' and (';' in after or secret in ('1', '&1abc', '*2x')):
            continue  # `password = hunter2;`, `secret = 1`
        if secret == '1' and 'password' not in middle.lower():
            continue  # `token = 0` is a number
        written = redact_credentials(text, '[REDACTED]', style='code' if code else 'prose')
        inner = secret if len(secret) > 2 else None
        core = max(re.findall(r'[\w-]+', secret), key=len)
        left = written[len(before):] if written.startswith(before) else written
        assert written.startswith(before) and '[REDACTED]' in left, (number, text, written)
        assert (inner or '\0') not in left and (len(core) < 3 or core not in left), (number, text, written)
        tail = after.lstrip('.!)')
        assert written.endswith(tail) or after[:1] in '.!)', (number, text, written)
        assert redact_credentials(written, '[REDACTED]',
                                  style='code' if code else 'prose') == written, (number, text, written)


# The rules of commit 101c85b2, and the ones of the log.
def base_rule(text: str) -> str:
    text = re.sub(r'(?i)\b(?:authorization\s*:\s*bearer|bearer)\s+[^\s,;"\']+', '[X]', text)
    text = re.sub(r'(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*["\']?[^\s,;"\']+', '[X]',
                  text)
    return re.sub(r'\bsk-[A-Za-z0-9_-]{8,}', '[X]', text)


def test_a_report_hides_every_value_that_the_old_report_or_the_log_hides():
    """Free mixtures, not whole templates. A value is `v1x2`: a digit, so no sentence. No calls or `==`.
    The label of a flag stands at every place too: `--password = x`, `--api-key : x`, `--token "x"`."""
    rng = random.Random(1015)
    parts = [*LABELS, 'Cookie', 'Set-Cookie', 'bearer', 'Authorization: Bearer', 'Basic', 'a=', '=', ':', '"',
             "'", ' ', ' ', ' ', ',', ';', '&',
             '(', ')', '\n', '.', '-', 'word', '%', '\\"', '[', ']', '{', '}', '//', '@', '--token', '+',
             '--password', '--api-key', '--db-password', '--access-token', ' = ', ' : ', ' => ']
    for _ in range(50_000):
        text = ''.join(rng.choice(parts) if rng.random() < .7 else f'v{n}x{n}' for n in range(rng.randint(2,
                                                                                                          9)))
        if re.search(r'==|\w\(|cookie', text, re.I):
            continue
        values = set(re.findall(r'v[0-9]x[0-9]', text))
        written = redact_credentials(text, '[REDACTED]', style='prose')
        hidden = {v for v in values if v not in base_rule(text) or v not in _log_values(text)}
        assert not [v for v in hidden if v in written], (text, written, base_rule(text), redact_log(text))


def _log_values(text: str) -> str:
    """The log without its two rules for a whole header line: a report hides the value, not the sentence."""
    for pattern, replacement in _replacements('[X]', 'log'):
        if pattern not in (_AUTH_HEADER, _COOKIE_HEADER):
            text = pattern.sub(replacement, text)
    return text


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


@pytest.mark.parametrize('kind', ['v1', 'v2', 'share'])
@pytest.mark.parametrize('fmt', ['json', 'md', 'html'])
def test_a_whole_report_holds_no_generated_credential(tmp_path, fmt, kind):
    from patchtrace.report2.inputs import RedactionProfile
    rng, texts = random.Random(f'{fmt}{kind}'), {False: [], True: []}
    while min(map(len, texts.values())) < 60:
        before, middle, after, code, secret = generated(rng)
        if len(secret) > 2 and (before or not code):
            if before[-1:] == '"':
                middle = middle.replace('"', '\\"')
            texts[code].append(before + middle.replace(secret, f'k{len(texts[code])}v7{"cp"[code]}') + after)
    with create_sample(tmp_path / 'p') as service:
        match = next(m for m in service.project.matches if m.older and m.newer)
        for text in texts[False][:30]:
            service.annotate(match.id, text)
        project = service.project.model_copy(deep=True)
    match = next(m for m in project.matches if m.id == match.id)
    match.older[0].code = '\n'.join(texts[True])
    finding = project.interpretations[0].findings[0]
    finding.hypothesis = finding.hypothesis.model_copy(update={'unknowns': texts[False][30:]})
    options = {} if kind == 'v1' else {'report_version': 2}
    if kind == 'share':
        options['redaction'] = RedactionProfile.share()
    else:
        options['include_code'] = True
    out = tmp_path / f'r.{fmt}'
    export_project(project, fmt, out, **options)
    written = out.read_text(encoding='utf-8')
    assert re.findall(r'k[0-9]+v7[cp]', written) == [] and 'REDACTED' in written


@pytest.mark.parametrize('style', ['log', 'prose', 'code'])
def test_hostile_text_is_redacted_in_linear_time(style):
    """A quarter MiB per input: a quadratic rule needs minutes here, a linear one milliseconds."""
    rng = random.Random(7)
    units = [part for case in HOSTILE.values() for part in case if part]
    mixed = ''.join(rng.choice(units) for _ in range(MEGABYTE // 16))[:MEGABYTE // 4]
    for head, unit in [*HOSTILE.values(), ('', 'authorization: basic '), ('authorization: x', ' '), ('', 'bearer a'),
                       ('Cookie: ', 'a=b; '), ('Cookie: ', 'a='), ('token=', 'a,'), ('password: ', 'a('),
                       ('', mixed),
                       ('', 'password='), ('', 'password: a;'), ('', 'token:"'), ('', "secret='a\\\\'b "),
                       ('', 'password: bearer '),
                       ('', 'authorization: a b="c" '), ('Cookie: ', 'a="b", '), ('', 'cookie: a="b '),
                       ('', '%s&password='),
                       ('password=', '%s&a='), ('', 'token=a_('), ('', 'secret = a' + ' + b' * 40),
                       ('"', 'password=x '),
                       ('password=', 'a(b)'), ('', 'bearer bearer '), ('', 'token => L"a" '),
                       ('// ', 'password: x (y) '),
                       # Two parts of the pattern of a format can match these. The second one would not end.
                       ('', 'password=' + '%0000d' * 6 + 'x '), ('password=', '--a=%0000d')]:
        assert_linear(lambda text: redact_credentials(text, '[REDACTED]', style=style),
                      lambda n, head=head, unit=unit: (head + unit * (n // len(unit) + 1))[:n],
                      MEGABYTE // 4, 4.0, (head, unit[:20]))
