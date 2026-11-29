"""Compose must prepare a config the non-root container can actually read."""

import stat
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_hardening_and_readonly_config_mount() -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["aegiswol-webui"]

    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert svc["security_opt"] == ["no-new-privileges:true"]
    assert svc["tmpfs"] == ["/tmp:size=16m,mode=1777"]
    assert "./config.yaml:/etc/aegiswol-webui/config.yaml:ro" in svc["volumes"]
    assert "aegiswol_webui_data:/var/lib/aegiswol-webui" in svc["volumes"]


def test_compose_init_fixes_ownership_with_required_capabilities() -> None:
    script = ROOT / "scripts" / "compose-init.sh"
    assert script.is_file()
    assert script.stat().st_mode & stat.S_IXUSR

    text = script.read_text(encoding="utf-8")
    assert "install -m 0600" in text
    assert "--user root" in text
    assert "--cap-add CHOWN --cap-add DAC_READ_SEARCH" in text
    assert "--entrypoint chown" in text
    assert "-R 10001:10001" in text
    # The runtime mount stays read-only; the one-off chown uses its own rw mount.
    assert ":/mnt/aegiswol-webui-config.yaml:rw" in text
    assert "/var/lib/aegiswol-webui" in text


def test_dockerfile_uid_and_docs_match_init_script() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "groupadd -g 10001" in dockerfile
    assert "USER 10001:10001" in dockerfile

    deploy_doc = (ROOT / "docs" / "deployment.md").read_text(encoding="utf-8")
    assert "./scripts/compose-init.sh" in deploy_doc
    assert "sudo chown" not in deploy_doc
