from __future__ import annotations

import pytest
from pydantic import ValidationError

from configbot.repo.schema import BundleSpec, FileSpec, HostSpec


def _file(**kw: object) -> dict[str, object]:
    return {"src": "a.j2", "dest": "/opt/stacks/a", **kw}


class TestFileSpec:
    @pytest.mark.parametrize(
        "dest",
        [
            "opt/stacks/a",  # relative
            "/opt/stacks/../../etc/shadow",  # traversal
            "C:\\opt\\a",  # windows path
            "/opt/stacks/./a",  # non-canonical
        ],
    )
    def test_rejects_unsafe_dest(self, dest: str) -> None:
        with pytest.raises(ValidationError):
            FileSpec.model_validate(_file(dest=dest))

    def test_canonicalises_dest(self) -> None:
        spec = FileSpec.model_validate(_file(dest="/opt/stacks//jellyfin/"))
        assert spec.dest == "/opt/stacks/jellyfin"

    @pytest.mark.parametrize("mode", ["644", "0644", "0755", "4755"])
    def test_accepts_octal_modes(self, mode: str) -> None:
        assert FileSpec.model_validate(_file(mode=mode)).mode.startswith("0")

    @pytest.mark.parametrize("mode", ["rw-r--r--", "0999", "", "08"])
    def test_rejects_bad_modes(self, mode: str) -> None:
        with pytest.raises(ValidationError):
            FileSpec.model_validate(_file(mode=mode))

    def test_octal_mode_property(self) -> None:
        assert FileSpec.model_validate(_file(mode="0600")).octal_mode == 0o600

    def test_requires_exactly_one_content_source(self) -> None:
        with pytest.raises(ValidationError, match="exactly one"):
            FileSpec.model_validate({"dest": "/opt/stacks/a"})
        with pytest.raises(ValidationError, match="exactly one"):
            FileSpec.model_validate({"dest": "/opt/stacks/a", "src": "a.j2", "content": "x"})

    def test_src_may_not_escape_the_bundle(self) -> None:
        with pytest.raises(ValidationError, match="relative path inside"):
            FileSpec.model_validate(_file(src="../../secrets.j2"))

    def test_unknown_keys_are_rejected(self) -> None:
        with pytest.raises(ValidationError):
            FileSpec.model_validate(_file(destination="/opt/stacks/typo"))


class TestHostSpec:
    def _host(self, **kw: object) -> dict[str, object]:
        return {"id": "h1", "address": "10.0.0.1", "allowed_paths": ["/opt/stacks"], **kw}

    def test_allowed_paths_is_required_and_non_empty(self) -> None:
        with pytest.raises(ValidationError):
            HostSpec.model_validate({"id": "h1", "address": "10.0.0.1"})
        with pytest.raises(ValidationError):
            HostSpec.model_validate(self._host(allowed_paths=[]))

    def test_root_is_not_an_acceptable_allowed_path(self) -> None:
        with pytest.raises(ValidationError, match="writing anywhere"):
            HostSpec.model_validate(self._host(allowed_paths=["/"]))

    def test_proxmox_requires_node_and_token(self) -> None:
        with pytest.raises(ValidationError, match="requires 'node'"):
            HostSpec.model_validate(self._host(kind="proxmox"))
        with pytest.raises(ValidationError, match="requires 'api_token_secret'"):
            HostSpec.model_validate(self._host(kind="proxmox", node="pve1"))

    def test_proxmox_can_never_auto_apply(self) -> None:
        host = HostSpec.model_validate(
            self._host(kind="proxmox", node="pve1", api_token_secret="bws://pve/token")
        )
        assert host.auto_apply is False

    def test_rejects_malformed_secret_refs(self) -> None:
        with pytest.raises(ValidationError, match="bws://"):
            HostSpec.model_validate(self._host(ssh_key_secret="just-a-string"))

    def test_rejects_both_key_sources(self) -> None:
        with pytest.raises(ValidationError, match="at most one"):
            HostSpec.model_validate(
                self._host(ssh_key="/etc/k", ssh_key_secret="bws://ssh-keys/h1")
            )


class TestBundleSpec:
    def _bundle(self, **kw: object) -> dict[str, object]:
        return {"name": "b1", "host": "h1", "files": [_file()], **kw}

    def test_scalar_host_shorthand_becomes_a_list(self) -> None:
        assert BundleSpec.model_validate(self._bundle()).hosts == ["h1"]

    def test_requires_a_target(self) -> None:
        data = self._bundle()
        data.pop("host")
        with pytest.raises(ValidationError, match="'host', 'hosts', or 'tags'"):
            BundleSpec.model_validate(data)

    def test_tags_alone_are_a_valid_target(self) -> None:
        data = self._bundle()
        data.pop("host")
        assert BundleSpec.model_validate({**data, "tags": ["docker"]}).tags == ["docker"]

    def test_rejects_duplicate_dest_within_a_bundle(self) -> None:
        files = [_file(src="a.j2"), _file(src="b.j2")]
        with pytest.raises(ValidationError, match="duplicate dest"):
            BundleSpec.model_validate(self._bundle(files=files))

    def test_requires_at_least_one_file(self) -> None:
        with pytest.raises(ValidationError):
            BundleSpec.model_validate(self._bundle(files=[]))
