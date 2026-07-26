"""Bitwarden Secrets Manager provider.

The official SDK is synchronous and Rust-backed, so every call is pushed to a
worker thread rather than blocking the event loop that the applier is streaming
run logs on.

``warm()` is the important method: a plan that renders forty files referencing a
dozen secrets must not make a dozen round trips. One project list plus one secret
list plus one bulk fetch covers the whole run.

Import is lazy from :func:`configbot.render.secrets.build_provider` — the SDK
ships as a platform-specific wheel and the core package must install without it.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from configbot.render.secrets import (
    SecretBackendError,
    SecretNotFoundError,
    SecretProvider,
    SecretRef,
    Sensitive,
)

log = logging.getLogger(__name__)


class BitwardenProvider(SecretProvider):
    """Resolves ``bws://<project-name>/<secret-key>`` against Secrets Manager."""

    def __init__(
        self,
        *,
        access_token: str,
        organization_id: str | None = None,
        state_file: str | None = None,
        api_url: str = "https://api.bitwarden.com",
        identity_url: str = "https://identity.bitwarden.com",
    ) -> None:
        self._access_token = access_token
        self._organization_id = organization_id
        self._state_file = state_file
        self._api_url = api_url
        self._identity_url = identity_url

        self._client: Any = None
        self._values: dict[SecretRef, Sensitive] = {}
        self._loaded = False
        self._lock = asyncio.Lock()

    # --- SDK plumbing (all of this runs in a worker thread) -----------------

    def _connect(self) -> Any:
        try:
            from bitwarden_sdk import BitwardenClient, DeviceType, client_settings_from_dict
        except ImportError as exc:
            raise SecretBackendError(
                "the bitwarden-sdk package is not installed; "
                "install configbot with the 'bitwarden' extra"
            ) from exc

        client = BitwardenClient(
            client_settings_from_dict(
                {
                    "apiUrl": self._api_url,
                    "identityUrl": self._identity_url,
                    "deviceType": DeviceType.SDK,
                    "userAgent": "configbot",
                }
            )
        )
        result = client.auth().login_access_token(self._access_token, self._state_file)
        if not getattr(result, "success", True):
            raise SecretBackendError(
                f"Bitwarden authentication failed: {getattr(result, 'error_message', 'unknown')}"
            )
        return client

    def _resolve_org_id(self, client: Any) -> str:
        if self._organization_id:
            return self._organization_id
        raise SecretBackendError(
            "bws_organization_id is not set; configbot cannot list Secrets Manager "
            "projects without it"
        )

    def _load_all(self) -> dict[SecretRef, Sensitive]:
        """Fetch every secret the machine account can see, keyed by project/key.

        Three calls total regardless of how many secrets are referenced.
        """
        client = self._client or self._connect()
        self._client = client
        org_id = self._resolve_org_id(client)

        try:
            projects_resp = client.projects().list(org_id)
            project_names = {
                str(p.id): p.name for p in _data_of(projects_resp, "projects list").data
            }

            listing = client.secrets().list(org_id)
            ids = [str(s.id) for s in _data_of(listing, "secrets list").data]

            if not ids:
                return {}

            detailed = client.secrets().get_by_ids(ids)
            records = _data_of(detailed, "secrets get_by_ids").data
        except SecretBackendError:
            raise
        except Exception as exc:
            raise SecretBackendError(f"Bitwarden request failed: {exc}") from exc

        values: dict[SecretRef, Sensitive] = {}
        for record in records:
            project_id = getattr(record, "project_id", None)
            project = project_names.get(str(project_id), "")
            if not project:
                # Secrets outside a project have no unambiguous bws:// name.
                continue
            values[SecretRef(project=project, key=record.key)] = Sensitive(record.value)
        return values

    # --- SecretProvider -----------------------------------------------------

    async def _ensure_loaded(self, *, force: bool = False) -> None:
        async with self._lock:
            if self._loaded and not force:
                return
            self._values = await asyncio.to_thread(self._load_all)
            self._loaded = True
            log.info("loaded %d secret(s) from Bitwarden", len(self._values))

    async def warm(self, refs: set[SecretRef]) -> None:
        await self._ensure_loaded()

    async def get(self, ref: SecretRef) -> Sensitive:
        await self._ensure_loaded()

        if value := self._values.get(ref):
            return value

        # A secret created since the last load is worth one retry before failing.
        await self._ensure_loaded(force=True)
        if value := self._values.get(ref):
            return value

        raise SecretNotFoundError(
            f"{ref} was not found in Bitwarden Secrets Manager "
            f"(project {ref.project!r}, key {ref.key!r})"
        )

    async def health(self) -> None:
        await self._ensure_loaded(force=True)

    async def close(self) -> None:
        self._values.clear()
        self._loaded = False
        self._client = None


def _data_of(response: Any, what: str) -> Any:
    """Unwrap the SDK's {success, data, errorMessage} envelope."""
    if not getattr(response, "success", True):
        raise SecretBackendError(
            f"Bitwarden {what} failed: {getattr(response, 'error_message', 'unknown error')}"
        )
    data = getattr(response, "data", None)
    if data is None:
        raise SecretBackendError(f"Bitwarden {what} returned no data")
    return data
