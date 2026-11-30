from scanner_core import scan_bytes


def test_detects_aws_key_redacted():
    data = b'config\nAWS_KEY=AKIAIOSFODNN7EXAMPLE\nmore'
    out = scan_bytes(data)
    aws = [f for f in out if f['rule'] == 'aws-access-key-id']
    assert len(aws) == 1
    assert aws[0]['line'] == 2
    assert 'AKIAIOSFODNN7EXAMPLE' not in aws[0]['match_redacted']
    assert 'sha256:' in aws[0]['match_redacted']


def test_detects_github_token_and_private_key():
    data = b'tok = "ghp_abcdefghijklmnopqrstuvwx"\n-----BEGIN RSA PRIVATE KEY-----\n'
    out = scan_bytes(data)
    rules = {f['rule'] for f in out}
    assert 'github-token' in rules
    assert 'private-key-block' in rules


def test_generic_assignment_and_redaction():
    data = b'api_key = "sk_live_abcdef1234567890"\npassword=hunter2\n'
    out = scan_bytes(data)
    gen = [f for f in out if f['rule'] == 'generic-secret-assignment']
    assert len(gen) == 1  # hunter2 is too short to flag
    assert 'sk_live_abcdef1234567890' not in gen[0]['match_redacted']


def test_clean_file_has_no_findings():
    assert scan_bytes(b'hello world\nnothing here\n') == []
