"""GitHub public REST API connector (public data only, official API).

Token (optional, Owner-provided PAT, read-only) is sent as an
Authorization header — never in URLs, logs or API responses. Without a
token the unauthenticated rate limit (60/h) applies and rate-limit
handling still works via 403/429 classification.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

import httpx

from app.core.config import get_settings
from app.osint.contract import (
    CollectionResult,
    ConnectorError,
    ConnectorMeta,
    Provenance,
    classify_status,
)
from app.osint.egress import SafeEgressTransport
from app.osint.ssrf import validate_url

META = ConnectorMeta(
    id="github-public",
    provider="github",
    version="1.0.0",
    capabilities=("user.profile", "user.repos", "repo.commits", "org.profile"),
    allowed_hosts=("api.github.com",),
    auth="optional_pat",
)


def _now() -> datetime:
    return datetime.now(UTC)


def dedup_hash(record: dict[str, Any]) -> str:
    key = f"{record.get('kind')}:{record.get('gid') or record.get('url')}"
    return hashlib.sha256(key.encode()).hexdigest()


def _login(login: str) -> str:
    login = login.strip()
    if not login or len(login) > 100 or any(ch in login for ch in "/?#"):
        raise ConnectorError("INVALID_INPUT", "Invalid GitHub login")
    return login


async def _get(
    path: str,
    *,
    page: int = 1,
    per_page: int = 30,
    client: httpx.AsyncClient | None = None,
) -> tuple[dict[str, Any] | list[dict[str, Any]], str]:
    settings = get_settings()
    url = f"https://api.github.com{path}?page={max(page, 1)}&per_page={min(max(per_page, 1), 100)}"
    validate_url(url, META.allowed_hosts)
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    own = client is None
    c = client or httpx.AsyncClient(
        follow_redirects=False,
        timeout=META.timeout_s,
        transport=SafeEgressTransport(META.allowed_hosts),
    )
    try:
        resp = await c.get(url, headers=headers)
        if resp.status_code != 200:
            raise ConnectorError(
                classify_status(resp.status_code),
                f"GitHub API error {resp.status_code}",
                resp.status_code,
            )
        if len(resp.content) > META.max_response_bytes:
            raise ConnectorError("PROVIDER_ERROR", "Response too large")
        data: dict[str, Any] | list[dict[str, Any]] = resp.json()
    finally:
        if own:
            await c.aclose()
    return data, url


async def fetch_user(login: str, *, client: httpx.AsyncClient | None = None) -> CollectionResult:
    login = _login(login)
    data, url = await _get(f"/users/{login}", client=client)
    if not isinstance(data, dict):
        raise ConnectorError("PROVIDER_ERROR", "Unexpected payload")
    record = {
        "kind": "github_user",
        "gid": data.get("id"),
        "login": data.get("login"),
        "name": data.get("name"),
        "company": data.get("company"),
        "blog": data.get("blog"),
        "location": data.get("location"),
        "public_repos": data.get("public_repos"),
        "html_url": data.get("html_url"),
    }
    provenance = Provenance(
        connector_id=META.id,
        provider=META.provider,
        source_url=url,
        retrieved_at=_now(),
        method="github.rest.users.get",
        query_ref=f"login={login}",
        provider_ids={"github_user_id": data.get("id"), "login": data.get("login")},
    )
    return CollectionResult([record], provenance)


async def fetch_user_repos(
    login: str,
    *,
    page: int = 1,
    per_page: int = 30,
    client: httpx.AsyncClient | None = None,
) -> CollectionResult:
    login = _login(login)
    data, url = await _get(f"/users/{login}/repos", page=page, per_page=per_page, client=client)
    if not isinstance(data, list):
        raise ConnectorError("PROVIDER_ERROR", "Unexpected payload")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for repo in data:
        gid = repo.get("id")
        if gid is None or str(gid) in seen:
            continue
        seen.add(str(gid))
        records.append(
            {
                "kind": "github_repo",
                "gid": gid,
                "full_name": repo.get("full_name"),
                "html_url": repo.get("html_url"),
                "description": (repo.get("description") or "")[:512],
                "language": repo.get("language"),
                "stars": repo.get("stargazers_count"),
                "fork": repo.get("fork"),
                "pushed_at": repo.get("pushed_at"),
                "owner_login": (repo.get("owner") or {}).get("login"),
            }
        )
    provenance = Provenance(
        connector_id=META.id,
        provider=META.provider,
        source_url=url,
        retrieved_at=_now(),
        method="github.rest.repos.list_for_user",
        query_ref=f"login={login}&page={page}&per_page={per_page}",
        provider_ids={"login": login},
    )
    page_info = {
        "page": page,
        "per_page": per_page,
        "next_page": page + 1 if len(records) == per_page else None,
    }
    return CollectionResult(records, provenance, page_info)


async def fetch_repo_commits(
    full_name: str,
    *,
    page: int = 1,
    per_page: int = 30,
    client: httpx.AsyncClient | None = None,
) -> CollectionResult:
    full_name = full_name.strip()
    if not full_name or "/" not in full_name or len(full_name) > 200:
        raise ConnectorError("INVALID_INPUT", "Invalid repository full_name")
    data, url = await _get(
        f"/repos/{full_name}/commits", page=page, per_page=per_page, client=client
    )
    if not isinstance(data, list):
        raise ConnectorError("PROVIDER_ERROR", "Unexpected payload")
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for commit in data:
        sha = commit.get("sha")
        if not sha or sha in seen:
            continue
        seen.add(sha)
        author = (commit.get("commit") or {}).get("author") or {}
        records.append(
            {
                "kind": "github_commit",
                "gid": sha,
                "repo_full_name": full_name,
                "message": str((commit.get("commit") or {}).get("message") or "")[:512],
                "author_name": author.get("name"),
                "author_email": None,
                "authored_at": author.get("date"),
                "html_url": (commit.get("html_url") or ""),
            }
        )
    provenance = Provenance(
        connector_id=META.id,
        provider=META.provider,
        source_url=url,
        retrieved_at=_now(),
        method="github.rest.repos.list_commits",
        query_ref=f"repo={full_name}&page={page}&per_page={per_page}",
        provider_ids={"repo": full_name},
    )
    page_info = {
        "page": page,
        "per_page": per_page,
        "next_page": page + 1 if len(records) == per_page else None,
    }
    return CollectionResult(records, provenance, page_info)
