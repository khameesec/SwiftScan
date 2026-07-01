#!/usr/bin/env python3
"""
open_redirect.py — Open Redirect vulnerability scanner
Detects: URL parameter-based redirects, header-based redirects, meta refresh redirects
Handles: SPAs, REST APIs, chained redirects
"""

import requests
import json
import sys
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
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
            print(f"[Open Redirect] Progress callback error: {e}")

# ── Payloads ─────────────────────────────────────────────────────────────────

# External domain we control (canary)
CANARY = "https://evil.com"

# Redirect payloads — various bypass techniques
REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",                         # Protocol-relative
    "//evil.com/%2F..",                   # Path traversal
    "https://evil.com%09",                # Tab character bypass
    "https://evil.com%00",                # Null byte bypass
    "https:///evil.com",                  # Triple slash
    "/\\evil.com",                        # Backslash bypass
    # Allowlist bypass: attacker domain as subdomain of expected trusted domain
    "https://evil.com.trusted.example.com",
    # Allowlist bypass: trusted domain appears only as a query param value
    "https://evil.com?trusted.example.com",
    # Allowlist bypass: URL fragment — some parsers stop at # when checking host
    "https://evil.com#trusted.example.com",
    # Allowlist bypass: trusted domain as path segment after @
    "https://evil.com@trusted.example.com",
    # Allowlist bypass: URL-encoded scheme to confuse naive string matching
    "https%3A%2F%2Fevil.com",
    # Allowlist bypass: host checking stops at first slash
    "https://evil.com/trusted.example.com",
    "%2Fevil.com",                         # URL-encoded slash
    "https://evil%E3%80%82com",           # Unicode dot bypass
]

# Common redirect parameter names — ordered by prevalence across frameworks
REDIRECT_PARAMS = [
    "to",                                      # Express/Node.js apps
    "redirect", "redirect_uri", "redirect_url",
    "url", "next", "return", "returnTo", "return_url",
    "goto", "target", "dest", "destination",
    "redir", "ref", "referer", "forward",
    "continue", "callback", "out", "view",
    "link", "location", "jump",
]

# REST endpoints for redirect behavior are captured at runtime by the crawler

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (OpenRedirect-Scanner/1.0)"})

def _get_session(url):
    """Get authenticated session if needed, otherwise return regular session."""
    session = auth.get_authenticated_session(url)
    session.headers.update({"User-Agent": "Mozilla/5.0 (OpenRedirect-Scanner/1.0)"})
    return session

# ── Detection helpers ─────────────────────────────────────────────────────────

def _is_redirect_to_canary(response):
    """Check if response genuinely redirected to our canary domain.
    
    A real open redirect means:
    - The server issued a 3xx with a Location header pointing to evil.com, OR
    - The final URL's HOST is actually evil.com (not just evil.com in the query string)
    
    We explicitly reject false positives where evil.com only appears as a query
    parameter value in the same host's URL.
    """
    # Walk redirect history — look for 3xx Location header pointing to canary
    for r in response.history:
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location", "")
            parsed_loc = urlparse(loc)
            # Must actually be navigating to evil.com as the host
            if parsed_loc.netloc and "evil.com" in parsed_loc.netloc:
                return f"Server issued {r.status_code} → Location: {loc}"
            # Protocol-relative or path-only redirects
            if loc.startswith("//") and "evil.com" in loc:
                return f"Server issued {r.status_code} → Location: {loc}"

    # When using allow_redirects=False, check the response itself directly
    if response.status_code in (301, 302, 303, 307, 308):
        loc = response.headers.get("Location", "")
        parsed_loc = urlparse(loc)
        if parsed_loc.netloc and "evil.com" in parsed_loc.netloc:
            return f"Server issued {response.status_code} → Location: {loc}"
        if loc.startswith("//") and "evil.com" in loc:
            return f"Server issued {response.status_code} → Location: {loc}"

    # Check if the final URL's host is actually evil.com
    final_host = urlparse(response.url).netloc
    if "evil.com" in final_host:
        return f"Final URL host is evil.com: {response.url}"

    return None

def _check_meta_refresh(html):
    """Check for meta refresh redirects in HTML."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup.find_all("meta", attrs={"http-equiv": True}):
        if tag.get("http-equiv", "").lower() == "refresh":
            content = tag.get("content", "")
            if "evil.com" in content:
                return f"Meta refresh redirect: {content}"
    return None

def _check_js_redirect(html):
    """Check for JavaScript-based redirects containing our canary."""
    if "evil.com" in html:
        # Look for common JS redirect patterns
        for pattern in ["location.href", "location.replace", "location.assign", "window.location"]:
            if pattern in html:
                return f"JavaScript redirect via {pattern}"
    return None

# ── Parameter discovery ───────────────────────────────────────────────────────

def _discover_redirect_params(url):
    """Find redirect-like parameters already in the URL."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    found = []
    for param in params:
        if any(rp in param.lower() for rp in REDIRECT_PARAMS):
            found.append(param)
    return found, params

def _discover_links_with_redirect_params(base_url, url, session=None):
    """Crawl the page and find links that contain redirect parameters."""
    if session is None:
        session = SESSION
    candidates = []
    try:
        r = session.get(url, timeout=10)  # FIX: use passed session, not global SESSION
        soup = BeautifulSoup(r.text, "html.parser")
        for tag in soup.find_all("a", href=True):
            href = urljoin(base_url, tag["href"])
            parsed = urlparse(href)
            params = parse_qs(parsed.query)
            for param in params:
                if any(rp in param.lower() for rp in REDIRECT_PARAMS):
                    candidates.append((href, param))
    except Exception:
        pass
    return candidates

# ── Scanners ──────────────────────────────────────────────────────────────────

def _scan_url_params(url, session=None):
    """Test open redirect in existing URL parameters."""
    if session is None:
        session = SESSION
    findings = []
    _emit_progress("scanning_url", url=url, method="URL Parameters (Open Redirect)")
    parsed = urlparse(url)
    existing_params, all_params = _discover_redirect_params(url)

    # Also probe common redirect param names even if not in URL
    params_to_test = list(set(existing_params + REDIRECT_PARAMS))

    for param in params_to_test:
        # Check if stop was requested
        if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
            break
        _emit_progress("testing_parameter", url=url, parameter=param, param_type="GET")
        for idx, payload in enumerate(REDIRECT_PAYLOADS):
            # Check for stop before each payload test
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                break
            _emit_progress("testing_payload", url=url, parameter=param, payload=payload[:50], payload_index=idx, total_payloads=len(REDIRECT_PAYLOADS))
            test_params = {k: v[0] for k, v in all_params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                r = SESSION.get(test_url, timeout=10, allow_redirects=True)

                evidence = (
                    _is_redirect_to_canary(r) or
                    _check_meta_refresh(r.text) or
                    _check_js_redirect(r.text)
                )

                if evidence:
                    _emit_progress("vulnerability_found", url=test_url, vulnerability_type="Open Redirect", parameter=param, payload=payload)
                    findings.append({
                        "type": "Open Redirect",
                        "method": "GET param",
                        "url": test_url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": evidence,
                        "status": r.status_code,
                        "final_url": r.url,
                    })
                    break  # One confirmed finding per param is enough

            except requests.RequestException:
                pass

    return findings

def _scan_links(base_url, url, session=None):
    """Test open redirect in links discovered by crawling."""
    if session is None:
        session = SESSION
    findings = []
    _emit_progress("scanning_url", url=url, method="Links (Open Redirect)")
    candidates = _discover_links_with_redirect_params(base_url, url, session=session)  # FIX: pass session

    for link_url, param in candidates:
        # Check if stop was requested
        if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
            break
        _emit_progress("testing_parameter", url=link_url, parameter=param, param_type="GET")
        parsed = urlparse(link_url)
        all_params = parse_qs(parsed.query, keep_blank_values=True)

        for idx, payload in enumerate(REDIRECT_PAYLOADS):
            # Check for stop before each payload test
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                break
            _emit_progress("testing_payload", url=link_url, parameter=param, payload=payload[:50], payload_index=idx, total_payloads=len(REDIRECT_PAYLOADS))
            test_params = {k: v[0] for k, v in all_params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                r = session.get(test_url, timeout=10, allow_redirects=True)
                evidence = _is_redirect_to_canary(r) or _check_meta_refresh(r.text)

                if evidence:
                    _emit_progress("vulnerability_found", url=test_url, vulnerability_type="Open Redirect (discovered link)", parameter=param, payload=payload)
                    findings.append({
                        "type": "Open Redirect (discovered link)",
                        "method": "GET",
                        "url": test_url,
                        "parameter": param,
                        "payload": payload,
                        "evidence": evidence,
                        "status": r.status_code,
                        "final_url": r.url,
                    })
                    break

            except requests.RequestException:
                pass

    return findings

def _scan_rest_endpoints(base_url, session=None):
    """Probe REST endpoints for redirect behavior using crawler-discovered endpoints.

    This avoids probing hardcoded paths that may not exist or are example strings.
    """
    if session is None:
        session = SESSION
    findings = []
    _emit_progress("scanning_url", url=base_url, method="REST Endpoints (Open Redirect)")

    # Attempt to get endpoints from session.crawl_result if populated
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
            endpoint_url = ep.get('url')
            method = ep.get('method', 'GET')
            # If endpoint has query params, iterate their names
            parsed = urlparse(endpoint_url)
            params = parse_qs(parsed.query)
            fields = list(params.keys()) or REDIRECT_PARAMS[:3]

            print(f"[Redirect]   → Probing {method} {endpoint_url}")

            for field in fields:
                # Check if stop was requested
                if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                    break
                _emit_progress("testing_parameter", url=endpoint_url, parameter=field, param_type=method)
                for idx, payload in enumerate(REDIRECT_PAYLOADS):
                    # Check for stop before each payload test
                    if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                        break
                    _emit_progress("testing_payload", url=endpoint_url, parameter=field, payload=payload[:50], payload_index=idx, total_payloads=len(REDIRECT_PAYLOADS))
                    try:
                        if method == 'POST':
                            body = {field: payload}
                            r = session.post(endpoint_url, json=body, timeout=10, allow_redirects=True)
                        else:
                            r = session.get(endpoint_url, params={field: payload}, timeout=10, allow_redirects=True)

                        evidence = _is_redirect_to_canary(r) or _check_meta_refresh(r.text) or _check_js_redirect(r.text)

                        if evidence:
                            # Construct a clickable PoC URL with the parameter and payload appended
                            parsed_url = urlparse(endpoint_url)
                            query_params = parse_qs(parsed_url.query)
                            query_params[field] = [payload]
                            poc_url = urlunparse(parsed_url._replace(query=urlencode(query_params, doseq=True)))

                            _emit_progress("vulnerability_found", url=poc_url, vulnerability_type="Open Redirect (REST endpoint)", parameter=field, payload=payload)
                            findings.append({
                                "type": "Open Redirect (REST endpoint)",
                                "method": f"REST {method}",
                                "url": poc_url,
                                "parameter": field,
                                "payload": payload,
                                "evidence": evidence,
                                "status": r.status_code,
                                "final_url": r.url,
                            })
                            break

                    except requests.RequestException:
                        pass
        except Exception:
            pass

    return findings

# ── Main entry ────────────────────────────────────────────────────────────────

# Well-known redirect endpoint paths to probe directly when crawler data is unavailable.
# These are very common across frameworks (Express, Spring, Laravel, etc.)
_COMMON_REDIRECT_PATHS = [
    "/redirect",
    "/go",
    "/out",
    "/exit",
    "/link",
    "/jump",
    "/forward",
    "/r",
    "/redir",
    "/api/redirect",
    "/api/go",
]

def _probe_common_redirect_paths(base_url, session):
    """Probe well-known redirect endpoint paths directly from the base URL.

    Useful for SPAs where the crawler may not have captured these paths via XHR.
    Tests each path with each redirect payload on each common redirect param name.
    Uses allow_redirects=False to inspect the raw 302 Location header directly —
    this avoids SSL errors when following redirects to evil.com and correctly
    detects allowlist-bypass patterns like ?url=https://github.com/juice-shop/juice-shop.
    """
    findings = []
    _emit_progress("scanning_url", url=base_url, method="Common Redirect Paths")
    for path in _COMMON_REDIRECT_PATHS:
        endpoint = base_url.rstrip('/') + path
        # Quick reachability check — skip 404s immediately
        try:
            probe = session.get(endpoint, timeout=5, allow_redirects=False)
            if probe.status_code == 404:
                continue
        except Exception:
            continue

        for param in REDIRECT_PARAMS[:12]:  # Test the most common redirect param names (includes 'to')
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                return findings
            _emit_progress("testing_parameter", url=endpoint, parameter=param, param_type="GET")
            for idx, payload in enumerate(REDIRECT_PAYLOADS):
                if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                    return findings
                test_url = f"{endpoint}?{param}={payload}"
                _emit_progress("testing_payload", url=endpoint, parameter=param,
                               payload=payload[:50], payload_index=idx,
                               total_payloads=len(REDIRECT_PAYLOADS))
                try:
                    # Use allow_redirects=False to read the raw 302 Location header
                    # directly — prevents SSL errors when evil.com is unreachable and
                    # correctly handles allowlist-bypass payloads (302 → evil.com).
                    r = session.get(test_url, timeout=10, allow_redirects=False)
                    evidence = (
                        _is_redirect_to_canary(r) or
                        _check_meta_refresh(r.text) or
                        _check_js_redirect(r.text)
                    )
                    if evidence:
                        _emit_progress("vulnerability_found", url=test_url,
                                       vulnerability_type="Open Redirect",
                                       parameter=param, payload=payload)
                        findings.append({
                            "type":      "Open Redirect",
                            "method":    "GET param",
                            "url":       test_url,
                            "parameter": param,
                            "payload":   payload,
                            "evidence":  evidence,
                            "status":    r.status_code,
                            "final_url": r.headers.get('Location', r.url),
                        })
                        break  # One confirmed finding per param is enough
                except requests.RequestException:
                    pass
    return findings


def scan(url, session=None):
    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    is_spa = "#" in url
    if session is None:
        session = _get_session(url)

    print(f"[Redirect] Scanning: {url}")
    findings = []

    if is_spa:
        print("[Redirect] ⚡ SPA detected — probing REST endpoints + common redirect paths")
        findings += _scan_rest_endpoints(base_url, session)
        # FIX: also probe well-known redirect paths directly — /redirect?to= is often missed
        # by the crawler because it is rarely clicked during the short crawl window.
        findings += _probe_common_redirect_paths(base_url, session)
    else:
        print("[Redirect] Scanning URL parameters...")
        findings += _scan_url_params(url, session)
        print("[Redirect] Crawling for redirect links...")
        findings += _scan_links(base_url, url, session)

    count = len(findings)
    if count:
        print(f"[Redirect] ⚠  {count} potential vulnerability(s) found")
    else:
        print("[Redirect] ✓  No open redirect indicators found")

    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 open_redirect.py <url>")
        sys.exit(1)

    results = scan(sys.argv[1])
    print("\n── Results ──────────────────────────────")
    if results:
        print(json.dumps(results, indent=2))
    else:
        print("No vulnerabilities detected.")
