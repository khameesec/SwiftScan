#!/usr/bin/env python3
"""
file_upload.py — Insecure File Upload vulnerability scanner
Detects: unrestricted file type uploads, missing content-type validation,
         double extension bypasses, null byte bypasses

False-positive defence: fetches a baseline fingerprint at scan start.
Upload endpoints that return the SPA shell instead of a real API response
are discarded before evidence checks run.
"""

import os
import requests
import json
import sys
import io
import hashlib
from urllib.parse import urlparse, urljoin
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
            print(f"[File Upload] Progress callback error: {e}")

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (SwiftScan/1.0)"})

def _get_session(url):
    """Get authenticated session if needed, otherwise return regular session."""
    session = auth.get_authenticated_session(url)
    session.headers.update({"User-Agent": "Mozilla/5.0 (SwiftScan/1.0)"})
    return session

# ── Test files ───────────────────────────────────────────────────────────────

# Minimal fallback content
PHP_FALLBACK = b"<?php echo 'SWIFTSCAN_RCE'; ?>"
HTML_FALLBACK = b"<script>alert('SWIFTSCAN_XSS')</script>"
SVG_FALLBACK  = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
ZIP_FALLBACK  = b'PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
PDF_FALLBACK  = b"%PDF-1.4\n1 0 obj\n<<\n/Type /Catalog\n>>\nendobj\ntrailer\n<<\n/Root 1 0 R\n>>\n%%EOF"
PNG_FALLBACK  = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
TXT_FALLBACK  = b"SWIFTSCAN_FILE_UPLOAD_TEST_TEXT"

def _load_payload_file(local_name, fallback_content):
    """Attempt to load payload file from payloads/file_upload_payloads/ directory on disk."""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(script_dir, "payloads", "file_upload_payloads", local_name)
        if os.path.exists(path):
            with open(path, "rb") as f:
                return f.read()
    except Exception as e:
        print(f"[File Upload] Warning: Could not read payload file {local_name} from disk: {e}")
    return fallback_content

TEST_FILES = [
    # (target_filename, content, content_type, description)
    ("test.php",        _load_payload_file("test.php", PHP_FALLBACK),           "application/x-php",       "PHP script upload"),
    ("test.php.jpg",    _load_payload_file("test.php.jpg", PHP_FALLBACK),       "image/jpeg",              "Double extension bypass"),
    ("test.php%00.jpg", _load_payload_file("test_nullbyte.jpg", PHP_FALLBACK),  "image/jpeg",              "Null byte bypass"),
    ("test.phtml",      _load_payload_file("test.phtml", PHP_FALLBACK),         "image/jpeg",              "Alternative PHP extension"),
    ("test.html",       _load_payload_file("test.html", HTML_FALLBACK),         "text/html",               "HTML/XSS upload"),
    ("test.svg",        _load_payload_file("test.svg", SVG_FALLBACK),           "image/svg+xml",           "SVG with embedded script"),
    ("test.jpg",        _load_payload_file("test.jpg", PHP_FALLBACK),           "image/jpeg",              "PHP content with image MIME"),
    ("test.zip",        _load_payload_file("test.zip", ZIP_FALLBACK),           "application/zip",         "ZIP archive upload"),
    ("test.pdf",        _load_payload_file("test.pdf", PDF_FALLBACK),           "application/pdf",         "PDF document upload"),
    ("test.png",        _load_payload_file("test.png", PNG_FALLBACK),           "image/png",               "PNG image upload"),
    ("test.txt",        _load_payload_file("test.txt", TXT_FALLBACK),           "text/plain",              "Plain text file upload"),
]

# REST upload endpoints are discovered at runtime by the crawler (XHR/fetch capture)

# ── Baseline fingerprinting ───────────────────────────────────────────────────

def _build_baseline(base_url, session):
    """
    SHA-256 fingerprint two guaranteed-nonexistent paths.
    Any upload response whose body prefix matches is a catch-all — not a real endpoint.
    Returns a set of hex digest strings.
    """
    canary_paths = [
        "/swiftscan-upload-canary-xk29z",
        "/swiftscan-upload-canary-ab81q",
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
    """Return True if the response is a catch-all SPA shell or custom 404."""
    snippet = response.text[:2048].strip()

    # Hash match against baseline
    if baseline_hashes:
        h = hashlib.sha256(snippet.encode("utf-8", errors="replace")).hexdigest()
        if h in baseline_hashes:
            return True

    # Fallback: look for SPA shell markers in non-JSON responses
    content_type = response.headers.get("Content-Type", "")
    if "application/json" not in content_type:
        snippet_lower = snippet.lower()
        spa_markers = ["<app-root>", "ng-version=", "<div id=\"root\">",
                       "window.__nuxt__", "__next_data__"]
        if any(m in snippet_lower for m in spa_markers):
            return True

    return False

# ── Detection helpers ─────────────────────────────────────────────────────────

def _is_upload_accepted(response, baseline_hashes):
    """
    Return evidence string if the upload was genuinely accepted by a real endpoint.
    Rejects catch-all responses and generic HTML pages that happen to contain 'ok'.
    """
    # Juice Shop returns 204 No Content for accepted uploads — include it
    if response.status_code not in (200, 201, 204):
        return None

    # Discard SPA catch-all responses immediately
    if _is_catch_all(response, baseline_hashes):
        return None

    # HTTP 204 No Content is a strong signal: empty body means the server
    # accepted and processed the file without returning a body.
    # This is Juice Shop's pattern for /file-upload.
    if response.status_code == 204:
        return "Server returned HTTP 204 No Content — file accepted without body (typical REST upload acceptance)"

    content_type = response.headers.get("Content-Type", "")

    # Preferred path: JSON response — much more reliable than HTML keyword matching
    if "application/json" in content_type:
        try:
            data = response.json()
            if isinstance(data, dict):
                if data.get("status") == "success":
                    return f"JSON success response: {str(data)[:200]}"
                if "filename" in str(data).lower() or "path" in str(data).lower():
                    return f"Server returned file path in response: {str(data)[:200]}"
                # Explicit error means the endpoint exists but rejected — still interesting
                if data.get("status") == "error" and "file" in str(data).get("message", "").lower():
                    return None  # Endpoint exists but actively rejected — not a vuln
        except Exception:
            pass
        return None  # JSON but no success indicators — not a finding

    # HTML response path — only flag very specific upload success phrases
    # Avoid broad keywords like "ok" or "success" that appear in normal page text
    body = response.text
    specific_upload_phrases = [
        "file uploaded", "upload successful", "file saved",
        "upload complete", "successfully uploaded", "succesfully uploaded",
        "uploaded!",
    ]
    body_lower = body.lower()
    for phrase in specific_upload_phrases:
        if phrase in body_lower:
            return f"Server returned upload success phrase: '{phrase}'"

    return None

def _find_upload_forms(base_url, url, session=None):
    """Crawl page for file upload forms."""
    if session is None:
        session = SESSION
    forms = []
    try:
        r = session.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
        for form in soup.find_all("form"):
            has_file_input = any(
                inp.get("type", "").lower() == "file"
                for inp in form.find_all("input")
            )
            if has_file_input:
                raw_action = form.get("action", "").strip()
                if not raw_action or raw_action == "#":
                    action = url
                else:
                    action = urljoin(url, raw_action)
                method = form.get("method", "post").upper()
                file_field = next(
                    (inp.get("name", "file") for inp in form.find_all("input")
                     if inp.get("type", "").lower() == "file"),
                    "file"
                )
                # Extract other inputs to send them during upload
                form_data = {}
                for inp in form.find_all(["input", "textarea", "select"]):
                    name = inp.get("name")
                    typ = inp.get("type", "").lower()
                    if not name or typ == "file":
                        continue
                    form_data[name] = inp.get("value", "")
                forms.append({"action": action, "method": method, "field": file_field, "data": form_data})
    except Exception:
        pass
    return forms

# ── Scanners ──────────────────────────────────────────────────────────────────

def _test_endpoint(url, field, baseline_hashes, method="POST", session=None, data=None):
    """Test a single upload endpoint with all test files."""
    if session is None:
        session = SESSION
    findings = []
    _emit_progress("testing_parameter", url=url, parameter=field, param_type=method)
    for idx, (filename, content, content_type, description) in enumerate(TEST_FILES):
        # Check if stop was requested
        if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
            break
        _emit_progress("testing_payload", url=url, parameter=field, payload=filename[:50], payload_index=idx, total_payloads=len(TEST_FILES))
        try:
            file_obj = io.BytesIO(content)
            files = {field: (filename, file_obj, content_type)}
            if method == "POST":
                r = session.post(url, data=data, files=files, timeout=10)
            else:
                continue

            evidence = _is_upload_accepted(r, baseline_hashes)
            if evidence:
                _emit_progress("vulnerability_found", url=url, vulnerability_type="Insecure File Upload", parameter=field, payload=filename)
                findings.append({
                    "type": "Insecure File Upload",
                    "url": url,
                    "field": field,
                    "filename": filename,
                    "description": description,
                    "evidence": evidence,
                    "status": r.status_code,
                    "response_snippet": r.text[:300],
                })
                break  # One confirmed finding per endpoint is enough

        except requests.RequestException:
            pass
    return findings

def _scan_forms(base_url, url, baseline_hashes, session):
    """Test file upload forms found by crawling."""
    findings = []
    _emit_progress("scanning_url", url=url, method="Forms (File Upload)")
    forms = _find_upload_forms(base_url, url, session)
    for form in forms:
        print(f"[Upload]   → Testing form at {form['action']} (field: {form['field']})")
        _emit_progress("scanning_url", url=form['action'], method=form['method'])
        findings += _test_endpoint(form["action"], form["field"], baseline_hashes, form["method"], session, data=form.get("data"))
    return findings

def _scan_rest_endpoints(base_url, baseline_hashes, session):
    """Probe REST upload endpoints discovered by the crawler.

    This function no longer uses a hardcoded endpoint list. It attempts to
    read captured endpoints from `session.crawl_result.api_endpoints` if
    available; otherwise it returns no findings.
    """
    findings = []
    _emit_progress("scanning_url", url=base_url, method="REST Endpoints (File Upload)")

    endpoints = None
    try:
        if hasattr(session, 'crawl_result') and getattr(session, 'crawl_result'):
            endpoints = getattr(session.crawl_result, 'api_endpoints', None)
    except Exception:
        endpoints = None

    if not endpoints:
        return findings

    for ep in endpoints:
        try:
            url = ep.get('url')
            field = ep.get('post_data_field') or 'file'
            print(f"[Upload]   → Probing {ep.get('method','POST')} {url}")
            _emit_progress("scanning_url", url=url, method=ep.get('method','POST'))
            findings += _test_endpoint(url, field, baseline_hashes, ep.get('method','POST'), session)
        except Exception:
            pass

    return findings

# Well-known upload endpoint paths to probe directly as a fallback.
# These are common paths used by Node.js/Express, PHP, Django, Spring, Laravel, Rails apps.
_COMMON_UPLOAD_PATHS = [
    "/upload",             # Most common generic upload path
    "/api/upload",         # REST API upload (Express, Django REST, etc.)
    "/api/files",          # Generic file resource endpoint
    "/files/upload",       # Namespaced upload path
    "/media/upload",       # Django/media-based apps
    "/image/upload",       # Image-centric apps
    "/photo/upload",       # Social/photo apps
    "/attachment/upload",  # Ticketing/support apps
    "/file-upload",        # Node.js/Express convention (kebab-case)
    "/api/file-upload",    # REST variant of above
    "/rest/user/upload",   # REST user resource upload
    "/upload/file",        # Alternate path ordering
    "/api/media",          # Generic media endpoint
]


def _probe_common_upload_paths(base_url, baseline_hashes, session):
    """Probe well-known upload endpoint paths directly from the base URL.

    Useful for SPAs where the crawler may not capture the upload XHR call
    during the crawl window. Tries each path with a quick HEAD/GET probe
    first to skip true 404s before running full payload tests.
    """
    findings = []
    _emit_progress("scanning_url", url=base_url, method="Common Upload Paths")
    for path in _COMMON_UPLOAD_PATHS:
        endpoint = base_url.rstrip('/') + path
        # Quick reachability check — skip 404s to avoid wasting time
        try:
            probe = session.get(endpoint, timeout=5, allow_redirects=True)
            if probe.status_code == 404:
                continue
        except Exception:
            continue

        print(f"[Upload]   → Probing discovered upload path: {endpoint}")
        findings += _test_endpoint(endpoint, "file", baseline_hashes, "POST", session)
        if findings:
            break  # One confirmed upload endpoint found — stop probing more paths
    return findings


# ── Main entry ────────────────────────────────────────────────────────────────

def scan(url, session=None):
    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    is_spa = "#" in url
    if session is None:
        session = _get_session(url)

    print(f"[Upload] Scanning: {url}")

    # Build baseline BEFORE probing any real endpoints
    print("[Upload] Fingerprinting server catch-all responses...")
    baseline_hashes = _build_baseline(base_url, session)
    if baseline_hashes:
        print(f"[Upload] Baseline captured ({len(baseline_hashes)} fingerprint(s)) — catch-all detection active")
    else:
        print("[Upload] Warning: Could not build baseline — false positives may occur")

    findings = []

    if is_spa:
        print("[Upload] ⚡ SPA detected — probing REST endpoints + common upload paths")
        findings += _scan_rest_endpoints(base_url, baseline_hashes, session)
        # FIX: also probe well-known upload paths directly so /file-upload is always tested
        # even when the Playwright crawler doesn't capture the upload XHR call.
        if not findings:
            findings += _probe_common_upload_paths(base_url, baseline_hashes, session)
    else:
        findings += _scan_forms(base_url, url, baseline_hashes, session)
        findings += _scan_rest_endpoints(base_url, baseline_hashes, session)

    count = len(findings)
    if count:
        print(f"[Upload] ⚠  {count} potential vulnerability(s) found")
    else:
        print("[Upload] ✓  No insecure file upload indicators found")

    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 file_upload.py <url>")
        sys.exit(1)
    results = scan(sys.argv[1])
    print("\n── Results ──────────────────────────────")
    if results:
        print(json.dumps(results, indent=2))
    else:
        print("No vulnerabilities detected.")
