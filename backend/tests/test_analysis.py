from pathlib import Path

from app.entropy import high_entropy_tokens, shannon_entropy
from app.config import load_config
from app.models import ScanRequest
from app.pipeline import build_scan
from app.purl import to_purl
from app.rules import load_core_rulepack
from app.sarif import to_sarif


def test_shannon_entropy_orders_random_above_repetitive() -> None:
    assert shannon_entropy("aaaaaaaa") < shannon_entropy("a8Fk2Lp9Qz7Xw3Vn")


def test_high_entropy_token_detection() -> None:
    tokens = high_entropy_tokens('TOKEN = "a8Fk2Lp9Qz7Xw3Vn6Rt1Yb4Hc5Md0Ue"')
    assert tokens, "expected a high-entropy token to be flagged"


def test_purl_format() -> None:
    assert to_purl("python", "Jinja2", "3.1.2") == "pkg:pypi/jinja2@3.1.2"
    assert to_purl("npm", "lodash", "4.0.0") == "pkg:npm/lodash@4.0.0"


def test_core_rulepack_loads_from_yaml() -> None:
    pack = load_core_rulepack()
    assert pack.version != "fallback"
    assert len(pack.dependency_rules) >= 12
    assert len(pack.pattern_rules) >= 10
    ids = {rule.rule_id for rule in pack.pattern_rules}
    assert "SS-SECRET-AWS-001" in ids
    assert "SS-CRYPTO-WEAK-HASH-001" in ids


def _write_repo(root: Path) -> None:
    (root / "requirements.txt").write_text("jinja2==3.1.2\nrequests==2.20.0\n")
    (root / "app.py").write_text(
        "import yaml, hashlib, jinja2\n"
        'STRIPE = "sk_live_abcdef0123456789ABCDEF"\n'
        "def load(p):\n    return yaml.load(p)\n"
        "def weak(x):\n    return hashlib.md5(x).hexdigest()\n",
        encoding="utf-8",
    )


def test_pattern_rules_and_sarif(tmp_path: Path) -> None:
    _write_repo(tmp_path)
    scan = build_scan(ScanRequest(repository=str(tmp_path), branch="main", fail_on="high"))
    rule_ids = {finding.rule_id for finding in scan.findings}
    assert "SS-SCA-PY-JINJA2-001" in rule_ids  # SCA dependency rule
    assert "SS-SECRET-STRIPE-001" in rule_ids  # masked secret pattern rule
    assert "SS-DESERIALIZE-YAML-001" in rule_ids  # unsafe yaml.load
    assert "SS-CRYPTO-WEAK-HASH-001" in rule_ids  # weak hash

    # Dependency findings carry a PURL.
    jinja = next(f for f in scan.findings if f.rule_id == "SS-SCA-PY-JINJA2-001")
    assert jinja.purl == "pkg:pypi/jinja2@3.1.2"

    sarif = to_sarif(scan)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SecureScope"
    assert len(sarif["runs"][0]["results"]) == len(scan.findings)


def test_example_api_keys_are_not_reported_as_secrets(tmp_path: Path) -> None:
    (tmp_path / "settings.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        'API_KEY_HEADER_NAME = "X-API-Key"\n',
        encoding="utf-8",
    )
    scan = build_scan(ScanRequest(repository=str(tmp_path), branch="main", fail_on="high"))

    assert not any(finding.cwe == "CWE-798" for finding in scan.findings)


def test_securescopeignore_excludes_paths(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("jinja2==3.1.2\n")
    (tmp_path / ".securescopeignore").write_text("vendored.py\n")
    (tmp_path / "vendored.py").write_text('SECRET_TOKEN = "sk_live_abcdef0123456789ABCDEF"\n')
    scan = build_scan(ScanRequest(repository=str(tmp_path), branch="main", fail_on="high"))
    assert not any(f.file == "vendored.py" for f in scan.findings)


def test_suppress_yml_removes_findings(tmp_path: Path) -> None:
    _write_repo(tmp_path)
    suppress_dir = tmp_path / ".securescope"
    suppress_dir.mkdir()
    (suppress_dir / "suppress.yml").write_text(
        "suppress:\n  - rule_id: SS-CRYPTO-WEAK-HASH-001\n    reason: accepted risk\n"
    )
    scan = build_scan(ScanRequest(repository=str(tmp_path), branch="main", fail_on="high"))
    assert not any(f.rule_id == "SS-CRYPTO-WEAK-HASH-001" for f in scan.findings)


def test_securescope_yml_sets_fail_on(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.20.0\n")  # medium only
    (tmp_path / "securescope.yml").write_text("fail_on: medium\n")
    config = load_config(tmp_path)
    assert config.fail_on == "medium"
