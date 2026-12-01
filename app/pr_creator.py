from __future__ import annotations
import base64
import json
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

# In-memory cache so repeated scans don't burn GitHub API rate limit
_SHA_CACHE: Dict[str, Optional[str]] = {}


def _curl_api(
    url: str,
    method: str = "GET",
    token: Optional[str] = None,
    payload: Optional[dict] = None,
    timeout: int = 12,
) -> Tuple[int, dict | list | None, str]:
    cmd = [
        "curl", "-sS", "-L", "--max-time", str(timeout),
        "-X", method,
        "-H", "User-Agent: ChainSentinel-AI/1.1",
        "-H", "Accept: application/vnd.github+json",
        "-w", "\n__HTTP_CODE__:%{http_code}",
    ]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token.strip()}"]
    if payload is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(payload)]
    cmd.append(url)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        return 0, None, proc.stderr.strip()
    raw = proc.stdout
    marker = "\n__HTTP_CODE__:"
    code, body = 0, raw
    if marker in raw:
        body, code_str = raw.rsplit(marker, 1)
        try:
            code = int(code_str.strip())
        except ValueError:
            code = 0
    try:
        parsed = json.loads(body) if body.strip() else None
    except json.JSONDecodeError:
        parsed = None
    return code, parsed, body


def resolve_action_commit_sha(uses_ref: str, github_token: Optional[str] = None) -> Optional[str]:
    """Resolve `owner/repo@tag_or_branch` (or `owner/repo/subdir@ref`) to an immutable 40-char commit SHA."""
    if "@" not in uses_ref or uses_ref.startswith("./") or uses_ref.startswith("docker://"):
        return None
    action_path, ref = uses_ref.rsplit("@", 1)
    if re.match(r"^[a-fA-F0-9]{40}$", ref):
        return ref
    parts = action_path.split("/")
    if len(parts) < 2:
        return None
    repo_slug = f"{parts[0]}/{parts[1]}"
    cache_key = f"{repo_slug}@{ref}"
    if cache_key in _SHA_CACHE:
        return _SHA_CACHE[cache_key]

    # Single API call to /commits/{ref} resolves tags, annotated tags, and branches directly!
    code, data, _ = _curl_api(f"https://api.github.com/repos/{repo_slug}/commits/{ref}", token=github_token, timeout=8)
    sha = None
    if code == 200 and isinstance(data, dict) and isinstance(data.get("sha"), str) and len(data["sha"]) == 40:
        sha = data["sha"]
    _SHA_CACHE[cache_key] = sha
    return sha


def batch_resolve_action_shas(uses_refs: List[str], github_token: Optional[str] = None, max_resolve: int = 8) -> Dict[str, str]:
    """Resolve up to `max_resolve` unique unpinned third-party Action refs in parallel."""
    unique = []
    seen = set()
    for u in uses_refs:
        if u not in seen and "@" in u and not u.startswith("./") and not u.startswith("docker://"):
            _, ref = u.rsplit("@", 1)
            if not re.match(r"^[a-fA-F0-9]{40}$", ref):
                seen.add(u)
                unique.append(u)
    targets = unique[:max_resolve]
    resolved: Dict[str, str] = {}
    if not targets:
        return resolved

    def _work(u: str) -> Tuple[str, Optional[str]]:
        return u, resolve_action_commit_sha(u, github_token=github_token)

    with ThreadPoolExecutor(max_workers=6) as pool:
        for u, sha in pool.map(_work, targets):
            if sha:
                resolved[u] = sha
    return resolved


def create_hardening_pull_request(
    repo_slug: str,
    patched_files: Dict[str, str],
    pr_title: str,
    pr_body: str,
    github_token: str,
    base_branch: Optional[str] = None,
) -> Dict[str, str]:
    """Creates a real branch, commits hardened workflow files, and opens a GitHub Pull Request."""
    if not github_token or not github_token.strip():
        raise ValueError("GitHub Personal Access Token (with `repo` & `workflow` scopes) is required to open a PR.")
    if not patched_files:
        raise ValueError("No patched files available to commit.")

    # 1. Get repo info & default branch
    code, repo_info, raw = _curl_api(f"https://api.github.com/repos/{repo_slug}", token=github_token)
    if code != 200 or not isinstance(repo_info, dict):
        raise RuntimeError(f"Cannot access repository `{repo_slug}` (HTTP {code}). Check repository name and token permissions.")
    base = base_branch or repo_info.get("default_branch", "main")

    # 2. Get base branch HEAD SHA
    code, ref_info, _ = _curl_api(f"https://api.github.com/repos/{repo_slug}/git/ref/heads/{base}", token=github_token)
    if code != 200 or not isinstance(ref_info, dict):
        raise RuntimeError(f"Failed to read base branch `{base}` ref (HTTP {code}).")
    base_sha = ref_info["object"]["sha"]

    # 3. Create new hardening branch
    branch_name = f"chainsentinel/supply-chain-hardening-{int(time.time())}"
    code, br_res, br_raw = _curl_api(
        f"https://api.github.com/repos/{repo_slug}/git/refs",
        method="POST",
        token=github_token,
        payload={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
    )
    if code not in (200, 201):
        raise RuntimeError(
            f"Failed to create branch `{branch_name}` on `{repo_slug}` (HTTP {code}). "
            "Ensure your token has write access (or fork the repo first)."
        )

    # 4. Commit each patched file via GitHub Contents API
    committed_paths: List[str] = []
    for file_path, new_content in patched_files.items():
        f_code, f_meta, _ = _curl_api(
            f"https://api.github.com/repos/{repo_slug}/contents/{file_path}?ref={branch_name}",
            token=github_token,
        )
        file_sha = f_meta.get("sha") if (f_code == 200 and isinstance(f_meta, dict)) else None
        put_payload = {
            "message": f"security(ci): harden {file_path} via ChainSentinel AI",
            "content": base64.b64encode(new_content.encode("utf-8")).decode("ascii"),
            "branch": branch_name,
        }
        if file_sha:
            put_payload["sha"] = file_sha

        u_code, u_res, u_raw = _curl_api(
            f"https://api.github.com/repos/{repo_slug}/contents/{file_path}",
            method="PUT",
            token=github_token,
            payload=put_payload,
        )
        if u_code not in (200, 201):
            raise RuntimeError(
                f"Failed updating `{file_path}` (HTTP {u_code}). Note: updating `.github/workflows/*` requires the `workflow` OAuth scope on your PAT."
            )
        committed_paths.append(file_path)

    # 5. Open Pull Request
    pr_code, pr_res, pr_raw = _curl_api(
        f"https://api.github.com/repos/{repo_slug}/pulls",
        method="POST",
        token=github_token,
        payload={
            "title": pr_title,
            "body": pr_body,
            "head": branch_name,
            "base": base,
        },
    )
    if pr_code not in (200, 201) or not isinstance(pr_res, dict):
        raise RuntimeError(f"Branch created and files committed, but PR creation failed (HTTP {pr_code}): {pr_raw[:200]}")

    return {
        "pr_url": pr_res.get("html_url", ""),
        "pr_number": str(pr_res.get("number", "")),
        "branch": branch_name,
        "base": base,
        "files_updated": ", ".join(committed_paths),
    }
