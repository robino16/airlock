"""Every HTTP request this app sends goes through safe_request. From Airlock.

- Sends only to hosts in ALLOWED_HOSTS (exact match), over https; http only to a listed localhost
- Checks every redirect the same way
- Logs each request and its status: host and path, no query, secrets masked

Standard library only, so it also fits a one-file script.
"""

from __future__ import annotations

import logging
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Collection, Iterable, Mapping
from http.client import HTTPResponse
from urllib.parse import quote, urlsplit

# Exact host names. If they differ per environment, read them from a variable and add it
# to .env.example: set(os.environ["ALLOWED_HOSTS"].split(",")). Never list localhost in production.
ALLOWED_HOSTS: frozenset[str] = frozenset({"api.example.com"})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

log = logging.getLogger(__name__)


class BlockedRequest(Exception):
    """The URL is not on the allow-list, or not https."""


def check_url(url: str, allowed: Collection[str] | None = None) -> None:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.username is not None or parts.password is not None:
        raise BlockedRequest("credentials in the URL")
    if host not in (ALLOWED_HOSTS if allowed is None else allowed):
        raise BlockedRequest(f"host not allowed: {host!r}")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOCAL_HOSTS):
        raise BlockedRequest(f"https required: {parts.scheme}://{host}")


def shown(url: str, secrets: Iterable[str] = ()) -> str:
    """Host and path for the log: no query or fragment, secrets masked."""
    parts = urlsplit(url)
    text = f"{parts.hostname}{parts.path}"
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]").replace(quote(secret, safe=""), "[REDACTED]")
    return text


class _CheckRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, ref: str, allowed: Collection[str] | None, secrets: list[str]) -> None:
        self.ref, self.allowed, self.secrets = ref, allowed, secrets

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201 - urllib's signature
        try:
            check_url(newurl, self.allowed)
        except BlockedRequest as error:
            log.warning("[%s] blocked redirect to %s: %s", self.ref, shown(newurl, self.secrets), error)
            raise
        log.info("[%s] -> %s (redirect %s)", self.ref, shown(newurl, self.secrets), code)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def safe_request(
    method: str,
    url: str,
    *,
    data: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    secrets: Iterable[str] = (),
    log_fields: Mapping[str, object] | None = None,
    allowed: Collection[str] | None = None,
    timeout: float = 30,
) -> HTTPResponse:
    """Send a checked request. Use it as `with safe_request(...) as response:`.

    secrets: values to mask in the logged path, such as a user ID in /users/<id>.
    log_fields: what may be logged about the data sent. Nothing else from the body is logged.
    Raises BlockedRequest, urllib.error.HTTPError for 4xx and 5xx, or URLError.
    """
    ref = uuid.uuid4().hex[:8]
    secrets = list(secrets)
    try:
        check_url(url, allowed)
    except BlockedRequest as error:
        log.warning("[%s] blocked %s %s: %s", ref, method, shown(url, secrets), error)
        raise
    headers = dict(headers or {})
    log.info(
        "[%s] -> %s %s headers=%s fields=%s",
        ref, method, shown(url, secrets), sorted(headers), dict(log_fields or {}),
    )
    opener = urllib.request.build_opener(_CheckRedirects(ref, allowed, secrets))
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    start = time.monotonic()
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        log.info("[%s] <- %s %s (%d ms)", ref, error.code, error.reason, (time.monotonic() - start) * 1000)
        raise
    except urllib.error.URLError as error:
        log.warning("[%s] <- failed: %s", ref, error.reason)
        raise
    log.info("[%s] <- %s %s (%d ms)", ref, response.status, response.reason, (time.monotonic() - start) * 1000)
    return response
