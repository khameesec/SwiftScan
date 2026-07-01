#!/usr/bin/env python3
"""
dir_indexing.py — Directory Indexing / Information Disclosure scanner
Detects: open directory listings, exposed sensitive files, misconfigured servers

False-positive defence: fetches a baseline fingerprint at scan start using two
guaranteed-nonexistent paths. Any response whose body matches the baseline
(SPA catch-all / custom 404 page) is silently discarded before content checks run.
"""

import requests
import json
import sys
import hashlib
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import auth

# ── Progress callback system ──────────────────────────────────────────────────

_progress_callback = None

def set_progress_callback(callback):
    """Register a callback function to receive progress events."""
    global _progress_callback
    _progress_callback = callback

def _emit_progress(event_type, **kwargs):
    """Emit a progress event to the registered callback."""
    if _progress_callback:
        try:
            _progress_callback(event_type, **kwargs)
        except Exception as e:
            print(f"[Directory Indexing] Progress callback error: {e}")

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (SwiftScan/1.0)"})

def _get_session(url):
    """Get authenticated session if needed, otherwise return regular session."""
    session = auth.get_authenticated_session(url)
    session.headers.update({"User-Agent": "Mozilla/5.0 (SwiftScan/1.0)"})
    return session

# ── Wordlists ─────────────────────────────────────────────────────────────────

# Common directories that should never be publicly listed
SENSITIVE_DIRS = [
    "/uploads/", "/upload/", "/files/", "/backup/", "/backups/",
    "/admin/", "/administrator/", "/manage/", "/management/",
    "/config/", "/conf/", "/configuration/",
    "/logs/", "/log/", "/debug/",
    "/tmp/", "/temp/", "/cache/",
    "/src/", "/source/", "/code/",
    "/db/", "/database/", "/sql/",
    "/api/", "/api/v1/", "/api/v2/", "/api/v3/",
    "/static/", "/assets/", "/media/",
    "/private/", "/secret/", "/internal/",
    "/.git/", "/.svn/", "/.env",
    "/node_modules/", "/vendor/",
    "/test/", "/tests/", "/dev/",
    # Common unauthenticated REST API resource paths (across frameworks)
    "/api/users",         # Generic: user list (Django REST, Rails, Express)
    "/api/users/1",       # Generic: first user record
    "/api/admin",         # Generic: admin resource
    "/api/config",        # Generic: configuration endpoint
    "/api/settings",      # Generic: settings endpoint
    "/api/health",        # Generic: health check
    "/api/status",        # Generic: status endpoint
    "/api/info",          # Generic: app info
    "/api/debug",         # Generic: debug endpoint
    "/api/logs",          # Generic: logs endpoint
    "/api/keys",          # Generic: API keys endpoint
    "/api/tokens",        # Generic: tokens endpoint
    "/rest/user",         # Generic: REST user endpoint
    "/rest/admin",        # Generic: REST admin endpoint
    "/rest/config",       # Generic: REST config endpoint
    # Spring Boot Actuator (common in Java/Spring apps)
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/actuator/beans",
    "/actuator/mappings",
    # Laravel / PHP framework conventions
    "/api/auth",
    "/api/profile",
    # IETF well-known URIs (RFC 5785)
    "/.well-known/",
    "/.well-known/security.txt",
]


# Sensitive files that should never be publicly accessible
SENSITIVE_FILES = [
    "/.env", "/.env.local", "/.env.production",
    "/config.php", "/config.yml", "/config.yaml", "/config.json",
    "/database.yml", "/db.php",
    "/wp-config.php", "/wp-config-sample.php",
    "/.git/config", "/.git/HEAD",
    "/robots.txt", "/sitemap.xml",
    "/phpinfo.php", "/info.php", "/test.php",
    "/backup.sql", "/dump.sql", "/db.sql",
    "/package.json", "/composer.json", "/requirements.txt",
    "/Dockerfile", "/docker-compose.yml",
    "/.htaccess", "/.htpasswd",
    "/web.config", "/server.xml",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/readme.txt", "/README.md", "/CHANGELOG.md",
    "/install.php", "/setup.php",
]

# Signatures that indicate a directory listing is enabled
DIR_LISTING_SIGNATURES = [
    "index of /",
    "directory listing for",
    "parent directory",
    "[to parent directory]",
    "<title>index of",
    "last modified</a>",
    "apache server at",
    "nginx directory listing",
]

# Common SPA shell markers — if any appear in a 200 response body, it's a catch-all
SPA_SHELL_MARKERS = [
    "<app-root>", "ng-version=", "<div id=\"root\">",
    "<div id=\"app\">", "window.__nuxt__", "__NEXT_DATA__",
]

# ── Baseline fingerprinting ───────────────────────────────────────────────────

def _build_baseline(base_url, session):
    """
    Fetch two guaranteed-nonexistent paths and fingerprint their responses.

    SPAs and servers with catch-all routes return the same HTML shell for
    every unknown URL — always 200, always the same body. We SHA-256 hash
    the first 2048 chars of each canary response. During scanning, any
    response whose hash matches is treated as a catch-all and skipped.

    Returns a set of SHA-256 hex digest strings.
    """
    canary_paths = [
        "/swiftscan-canary-xk29z-nonexistent",
        "/swiftscan-canary-ab81q-alsonotreal",
    ]
    hashes = set()
    for path in canary_paths:
        try:
            r = session.get(f"{base_url}{path}", timeout=8, allow_redirects=True)
            snippet = r.text[:2048].strip()
            h = hashlib.sha256(snippet.encode("utf-8", errors="replace")).hexdigest()
            hashes.add(h)
        except Exception:
            pass
    return hashes

def _is_catch_all(response, baseline_hashes):
    """
    Return True if this response is a catch-all (SPA shell / custom 404).
    Checks:
      1. Body-prefix hash matches a baseline canary hash.
      2. Body contains known SPA shell markers.
    """
    snippet = response.text[:2048].strip()

    # Hash check
    if baseline_hashes:
        h = hashlib.sha256(snippet.encode("utf-8", errors="replace")).hexdigest()
        if h in baseline_hashes:
            return True

    # SPA marker check (fallback if baseline fetch failed)
    snippet_lower = snippet.lower()
    if any(marker.lower() in snippet_lower for marker in SPA_SHELL_MARKERS):
        return True

    return False

# ── Detection helpers ─────────────────────────────────────────────────────────

def _is_directory_listing(response, baseline_hashes):
    """Detect open directory listing in response."""
    if response.status_code != 200:
        return None
    if _is_catch_all(response, baseline_hashes):
        return None
    body_lower = response.text.lower()
    for sig in DIR_LISTING_SIGNATURES:
        if sig in body_lower:
            return f"Directory listing signature found: '{sig}'"
    return None


def _is_sensitive_api_exposed(response, path, baseline_hashes):
    """Detect REST API endpoints that expose sensitive data without authentication.

    Juice Shop and similar apps serve JSON arrays/objects from API paths
    that would never produce a traditional directory listing. This function
    catches those cases by checking for JSON responses containing user,
    admin, or credential data.
    """
    if response.status_code not in (200, 201):
        return None
    if _is_catch_all(response, baseline_hashes):
        return None

    content_type = response.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        return None  # Only flag genuine JSON API responses

    try:
        data = response.json()
    except Exception:
        return None

    # Convert to string for keyword scanning
    data_str = json.dumps(data, default=str).lower()

    # Sensitive data indicators in JSON API responses
    sensitive_indicators = [
        ("email",    "API exposes email addresses"),
        ("password", "API exposes password field"),
        ("passwordhash", "API exposes password hash"),
        ("totpsecret", "API exposes TOTP secret"),
        ("role",     "API exposes user role"),
        ("isadmin",  "API exposes admin flag"),
        ("token",    "API exposes authentication token"),
    ]
    for keyword, description in sensitive_indicators:
        if keyword in data_str:
            return f"Sensitive data exposure via unauthenticated API: {description} found at {path}"

    # Also flag large data dumps (lists with many items) as potential exposure
    if isinstance(data, list) and len(data) > 5:
        return f"Unauthenticated API endpoint returns {len(data)}-item data list at {path}"
    if isinstance(data, dict) and "data" in data and isinstance(data["data"], list) and len(data["data"]) > 5:
        return f"Unauthenticated API endpoint returns {len(data['data'])}-item data list at {path}"

    return None

def _is_sensitive_file_exposed(response, path, baseline_hashes):
    """Detect if a sensitive file is genuinely accessible (not a catch-all 200)."""
    if response.status_code != 200:
        return None
    if _is_catch_all(response, baseline_hashes):
        return None

    body = response.text
    body_lower = body.lower()

    # .env files — must contain KEY=VALUE patterns
    if ".env" in path:
        if "db_password" in body_lower or "secret_key" in body_lower \
                or "api_key" in body_lower or "app_key" in body_lower:
            return "Environment file with potential secrets exposed"
        # Check for generic KEY=VALUE lines (real .env format)
        env_lines = [l for l in body.splitlines() if "=" in l and not l.strip().startswith("#")]
        if len(env_lines) >= 2:
            return "Environment file exposed with key=value entries"
        return None

    # Git config — must contain git-specific markers
    if ".git" in path:
        if "[core]" in body or "repositoryformatversion" in body_lower:
            return "Git repository configuration exposed"
        return None

    # PHP / YAML / JSON config — must contain sensitive keywords AND look like config
    if path.endswith((".php", ".yml", ".yaml", ".json")):
        sensitive_keywords = ["password", "secret", "token", "private_key", "db_password", "db_"]
        for keyword in sensitive_keywords:
            if keyword in body_lower:
                return f"Potentially sensitive config file exposed (contains '{keyword}')"
        return None

    # SQL dumps — must contain actual SQL
    if path.endswith(".sql"):
        if "create table" in body_lower or "insert into" in body_lower:
            return "SQL dump file exposed"
        return None

    # robots.txt — must look like a real robots.txt
    if path == "/robots.txt":
        if "user-agent" in body_lower and "disallow" in body_lower:
            return "robots.txt reveals hidden paths (informational)"
        return None

    # All other files: only flag if content is clearly NOT the SPA shell
    # (catch-all check above already handled most cases)
    if len(body) > 50:
        return f"Sensitive path accessible: {path} ({response.status_code}, {len(body)} bytes)"

    return None

# ── Scanners ──────────────────────────────────────────────────────────────────

def _scan_directories(base_url, session, baseline_hashes):
    """Check each sensitive directory for open listing or sensitive API exposure."""
    findings = []
    _emit_progress("scanning_url", url=base_url, method="Sensitive Directories")
    for idx, path in enumerate(SENSITIVE_DIRS):
        url = f"{base_url}{path}"
        _emit_progress("testing_payload", url=url, parameter="path", payload=path[:50], payload_index=idx, total_payloads=len(SENSITIVE_DIRS))
        try:
            r = session.get(url, timeout=8, allow_redirects=True)
            evidence = _is_directory_listing(r, baseline_hashes)
            if evidence:
                _emit_progress("vulnerability_found", url=url, vulnerability_type="Directory Indexing", parameter="path", payload=path)
                findings.append({
                    "type": "Directory Indexing",
                    "url": url,
                    "status": r.status_code,
                    "evidence": evidence,
                    "severity": "Medium",
                    "response_snippet": r.text[:300],
                })
                continue
            # Also check for sensitive REST API data exposure (JSON responses)
            api_evidence = _is_sensitive_api_exposed(r, path, baseline_hashes)
            if api_evidence:
                _emit_progress("vulnerability_found", url=url, vulnerability_type="Sensitive File Exposure", parameter="path", payload=path)
                findings.append({
                    "type": "Sensitive File Exposure",
                    "url": url,
                    "status": r.status_code,
                    "evidence": api_evidence,
                    "severity": "High",
                    "response_snippet": r.text[:300],
                })
        except requests.RequestException:
            pass
    return findings

def _scan_sensitive_files(base_url, session, baseline_hashes):
    """Check for exposed sensitive files."""
    findings = []
    _emit_progress("scanning_url", url=base_url, method="Sensitive Files")
    for idx, path in enumerate(SENSITIVE_FILES):
        url = f"{base_url}{path}"
        _emit_progress("testing_payload", url=url, parameter="file", payload=path[:50], payload_index=idx, total_payloads=len(SENSITIVE_FILES))
        try:
            r = session.get(url, timeout=8, allow_redirects=False)
            evidence = _is_sensitive_file_exposed(r, path, baseline_hashes)
            if evidence:
                _emit_progress("vulnerability_found", url=url, vulnerability_type="Sensitive File Exposure", parameter="file", payload=path)
                severity = "High" if any(k in path for k in [".env", ".git", ".sql", "config", "wp-config"]) else "Low"
                findings.append({
                    "type": "Sensitive File Exposure",
                    "url": url,
                    "status": r.status_code,
                    "evidence": evidence,
                    "severity": severity,
                    "response_snippet": r.text[:300] if r.status_code == 200 else "",
                })
        except requests.RequestException:
            pass
    return findings

def _extract_paths_from_robots(base_url, session, baseline_hashes):
    """Parse robots.txt and test Disallow paths for directory listing."""
    findings = []
    _emit_progress("scanning_url", url=base_url, method="robots.txt Paths")
    try:
        r = session.get(f"{base_url}/robots.txt", timeout=8)
        if r.status_code != 200:
            return findings
        # Must be a real robots.txt, not the SPA shell
        if _is_catch_all(r, baseline_hashes):
            return findings
        if "user-agent" not in r.text.lower():
            return findings
        paths = []
        for line in r.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    paths.append(path)
        
        for idx, path in enumerate(paths):
            url = f"{base_url}{path}"
            _emit_progress("testing_payload", url=url, parameter="path", payload=path[:50], payload_index=idx, total_payloads=len(paths))
            try:
                resp = session.get(url, timeout=8)
                evidence = _is_directory_listing(resp, baseline_hashes)
                if evidence:
                    _emit_progress("vulnerability_found", url=url, vulnerability_type="Directory Indexing (via robots.txt)", parameter="path", payload=path)
                    findings.append({
                        "type": "Directory Indexing (via robots.txt)",
                        "url": url,
                        "status": resp.status_code,
                        "evidence": evidence,
                        "severity": "Medium",
                        "response_snippet": resp.text[:300],
                    })
            except requests.RequestException:
                pass
    except requests.RequestException:
        pass
    return findings

# ── Main entry ────────────────────────────────────────────────────────────────

def scan(url, session=None):
    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    if session is None:
        session = _get_session(url)

    print(f"[DirIndex] Scanning: {url}")

    # Build baseline BEFORE any real scanning
    print("[DirIndex] Fingerprinting server catch-all responses...")
    baseline_hashes = _build_baseline(base_url, session)
    if baseline_hashes:
        print(f"[DirIndex] Baseline captured ({len(baseline_hashes)} fingerprint(s)) — catch-all detection active")
    else:
        print("[DirIndex] Warning: Could not build baseline — false positives may occur")

    findings = []

    print("[DirIndex] Checking sensitive directories...")
    findings += _scan_directories(base_url, session, baseline_hashes)

    print("[DirIndex] Checking sensitive files...")
    findings += _scan_sensitive_files(base_url, session, baseline_hashes)

    print("[DirIndex] Checking robots.txt for hidden paths...")
    findings += _extract_paths_from_robots(base_url, session, baseline_hashes)

    count = len(findings)
    if count:
        print(f"[DirIndex] ⚠  {count} potential issue(s) found")
    else:
        print("[DirIndex] ✓  No directory indexing issues found")

    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 dir_indexing.py <url>")
        sys.exit(1)
    results = scan(sys.argv[1])
    print("\n── Results ──────────────────────────────")
    if results:
        print(json.dumps(results, indent=2))
    else:
        print("No vulnerabilities detected.")
