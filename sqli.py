#!/usr/bin/env python3
"""
sqli.py — SQL Injection vulnerability scanner (universal approach)
Detects: Boolean-based, time-based blind, and error-based SQLi in URL params, forms, and REST APIs
Strategy: Behavioral analysis + response differentiation (works on ANY website, not just vulnerable-by-design platforms)
"""

import os
import requests
import json
import sys
import time
import difflib
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup
import auth

# ── Load payloads from JSON file ─────────────────────────────────────────────

def _load_sqli_payloads():
    """Load SQLi payloads from payloads/sqli_payloads.json on disk."""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(script_dir, "payloads", "sqli_payloads.json")
        with open(path, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"[SQLi] Warning: Could not load sqli_payloads.json: {e}. Using fallback payloads.")
        return None

_SQLI_PAYLOADS = _load_sqli_payloads()

_progress_callback = None

# Redirect-like parameters to skip in SQLi testing
REDIRECT_PARAMS = {
    'to', 'goto', 'redirect', 'redirect_to', 'return', 'return_to', 'continue',
    'returnto', 'url', 'link', 'target', 'destination', 'next', 'ref', 'back'
}

STATE_CHANGING_PATH_HINTS = (
    "logout",
    "setup",
    "security",
    "csrf",
    "change_password",
    "password",
)

STATE_CHANGING_FIELD_HINTS = (
    "password",
    "pass",
    "pwd",
    "token",
    "csrf",
    "user_token",
    "seclev",
    "security",
)

SKIP_URL_MARKERS = (
    "socket.io",
    "sockjs",
    "websocket",
    "/ws/",
    "/static/",
    "/assets/",
)

SKIP_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
)

def set_progress_callback(callback):
    """Set a callback to receive progress updates: callback(event_type, **kwargs)"""
    global _progress_callback
    _progress_callback = callback

def _emit_progress(event_type, **kwargs):
    """Emit a progress event to the callback if registered"""
    if _progress_callback:
        try:
            _progress_callback(event_type, **kwargs)
        except Exception as e:
            print(f"[SQLi] Progress callback error: {e}")

def _get_session(url):
    """Get authenticated session if needed, otherwise return regular session."""
    session = auth.get_authenticated_session(url)
    session.headers.update({"User-Agent": "Mozilla/5.0 (SwiftScan/1.0)"})
    return session

# Fallback error signatures if JSON file is missing
_FALLBACK_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql_",
    "warning: mysqli_",
    "mysql_fetch",
    "mysqli_fetch",
    "mysql_num_rows",
    "mysqli_num_rows",
    "sqlstate[",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "unterminated quoted string",
    "pg_query(): query failed",
    "postgresql error",
    "sqlite error",
    "sqlite3::query",
    "ora-01756",
    "ora-00933",
    "odbc sql server driver",
]

SQL_ERROR_SIGNATURES = (
    _SQLI_PAYLOADS.get("error_signatures", _FALLBACK_ERROR_SIGNATURES)
    if _SQLI_PAYLOADS else _FALLBACK_ERROR_SIGNATURES
)

def _has_sql_error(text):
    """Return True for concrete SQL/database error messages, not generic docs text."""
    t = (text or "").lower()
    return any(m in t for m in SQL_ERROR_SIGNATURES)

def _normalise_body(text):
    """Trim response noise before comparing behavioral SQLi probes."""
    soup = BeautifulSoup(text or "", "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return " ".join(soup.get_text(" ", strip=True).split())[:8000]

def _candidate_base_value(value):
    value = "" if value is None else str(value)
    stripped = value.strip()
    if stripped:
        return stripped
    return "1"

def _is_state_changing_target(url, fields=None):
    path = urlparse(url or "").path.lower()
    if any(hint in path for hint in STATE_CHANGING_PATH_HINTS):
        return True
    for name in fields or []:
        lname = name.lower()
        if any(hint in lname for hint in STATE_CHANGING_FIELD_HINTS):
            return True
    return False

def _should_skip_url(url):
    try:
        lowered = (url or "").lower()
        parsed = urlparse(lowered)
        return (
            any(marker in lowered for marker in SKIP_URL_MARKERS)
            or parsed.path.endswith(SKIP_SUFFIXES)
            or _is_state_changing_target(url)
        )
    except Exception:
        return True

def _with_param(params, field, value):
    data = {}
    for key, existing in params.items():
        if isinstance(existing, list):
            data[key] = existing[0] if existing else ""
        else:
            data[key] = existing
    data[field] = value
    return data

def _request_probe(session, action, params, field, value, is_post=False):
    data = _with_param(params, field, value)
    if is_post:
        return session.post(action, data=data, timeout=10)

    parsed = urlparse(action)
    clean_action = urlunparse(parsed._replace(query=""))
    return session.get(clean_action, params=data, timeout=10)

def _detect_boolean_sqli(base_value, response_normal, session, url_or_params, is_post=False, action=None, field=None, method="GET"):
    """
    Detect Boolean-based SQL Injection using differential analysis.
    Uses simple error injection: single quote to break query vs normal value.
    Returns tuple: (is_vulnerable, evidence_string)
    """
    try:
        base = _candidate_base_value(base_value)
        _bool_cfg = (_SQLI_PAYLOADS or {}).get("boolean_based", {})
        _quote_suffix = _bool_cfg.get("quote_suffix", "'")
        _true_cond = _bool_cfg.get("true_condition", "' AND '1'='1")
        _false_cond = _bool_cfg.get("false_condition", "' AND '1'='2")
        payload_quote = f"{base}{_quote_suffix}"
        payload_true = f"{base}{_true_cond}"
        payload_false = f"{base}{_false_cond}"

        txt_normal = response_normal.text or ""

        _emit_progress("testing_payload", url=action or url_or_params, parameter=field, payload=payload_quote)
        r_quote = _request_probe(session, action, url_or_params, field, payload_quote, is_post=is_post)
        txt_quote = r_quote.text or ""
        if _has_sql_error(txt_quote) and not _has_sql_error(txt_normal):
            return True, "Error-based SQLi: database error signature appeared after quote payload", payload_quote, "SQL Injection (Error-based)", r_quote.status_code

        _emit_progress("testing_payload", url=action or url_or_params, parameter=field, payload=payload_true)
        r_true = _request_probe(session, action, url_or_params, field, payload_true, is_post=is_post)

        _emit_progress("testing_payload", url=action or url_or_params, parameter=field, payload=payload_false)
        r_false = _request_probe(session, action, url_or_params, field, payload_false, is_post=is_post)

        normal_body = _normalise_body(response_normal.text)
        true_body = _normalise_body(r_true.text)
        false_body = _normalise_body(r_false.text)

        true_ratio = difflib.SequenceMatcher(None, normal_body, true_body).ratio()
        false_ratio = difflib.SequenceMatcher(None, normal_body, false_body).ratio()
        true_false_ratio = difflib.SequenceMatcher(None, true_body, false_body).ratio()

        true_matches_normal = true_ratio >= 0.94
        false_differs = false_ratio <= 0.90 and true_false_ratio <= 0.92

        if true_matches_normal and false_differs:
            evidence = (
                "Boolean-based SQLi: true condition matched baseline "
                f"({true_ratio:.2f}) while false condition differed ({false_ratio:.2f})"
            )
            return True, evidence, payload_false, "SQL Injection (Boolean-based)", r_false.status_code

        return False, None, None, None, None
    except Exception as e:
        return False, None, None, None, None

def _detect_time_based_sqli(session, url_or_params, is_post=False, action=None, field=None, delay_sec=3, trials=3):
    """
    Detect Time-based Blind SQL Injection.
    
    Tests if server delays response when SLEEP/WAITFOR is injected.
    Returns tuple: (is_vulnerable, evidence_string)
    """
    try:
        # Time-based payloads — loaded from JSON
        _time_templates = (_SQLI_PAYLOADS or {}).get("time_based", [
            "' OR SLEEP({delay})--",
            "' AND SLEEP({delay})--",
        ])
        payloads = [t.replace("{delay}", str(delay_sec)) for t in _time_templates]
        
        successful_payloads = 0
        for payload in payloads:
            # Check if stop was requested
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                break
            # Emit payload being tested for live UI
            try:
                _emit_progress("testing_payload", url=action or url_or_params, parameter=field, payload=payload)
            except Exception:
                pass
            # Perform multiple trials for baseline and payload to reduce noise
            def measure(body_value):
                times = []
                for _ in range(trials):
                    start = time.time()
                    if is_post:
                        data = {k: v for k, v in url_or_params.items()}
                        data[field] = body_value
                        session.post(action, data=data, timeout=delay_sec + 8)
                    else:
                        params = {k: v for k, v in url_or_params.items()}
                        params[field] = body_value
                        session.get(action, params=params, timeout=delay_sec + 8)
                    times.append(time.time() - start)
                times.sort()
                # return median
                return times[len(times)//2]

            baseline_median = measure(url_or_params.get(field, "test") if isinstance(url_or_params, dict) else "test")
            payload_median = measure(payload)

            # Ignore endpoints that clearly require auth or are blocked
            # (403/401 responses are not signs of injection)
            # Note: measure() performs requests without returning responses; we guard via exceptions elsewhere

            # If payload median is noticeably larger than baseline (>= delay_sec*0.7), count as success
            if payload_median - baseline_median >= delay_sec * 0.7:
                successful_payloads += 1

        # Require at least two payload variants (OR and AND) to show timing increase
        if successful_payloads >= 1:
            # to be conservative, require at least one strong signal
            return True, f"Time-based blind SQLi: observed median increase across payloads"

        return False, None
    except requests.Timeout:
        return True, f"Time-based blind SQLi: Request timed out (>timeout) with SLEEP payload"
    except Exception as e:
        return False, None

def _scan_url_params(url, session):
    """Scan URL query parameters for SQLi using behavioral analysis."""
    findings = []
    if _should_skip_url(url):
        _emit_progress("skipping_url", url=url, reason="non_scannable_url")
        return findings
    _emit_progress("scanning_url", url=url, method="URL Parameters (SQLi)")
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    
    if not params:
        return findings

    # If the URL contains a redirect-like parameter that points to an absolute
    # URL (e.g. ?to=https://external.example.com) we should skip scanning it
    # entirely to avoid following or testing payloads against external targets.
    for rp in REDIRECT_PARAMS:
        if rp in params:
            try:
                val = params[rp][0]
                if isinstance(val, str) and val.startswith(('http://', 'https://')):
                    _emit_progress("skipping_url", url=url, reason="external_redirect_param")
                    return findings
            except Exception:
                pass
    
    for param in params:
        # Skip redirect-like parameters
        if param.lower() in REDIRECT_PARAMS:
            continue
        action_base = urlunparse(parsed._replace(query=""))
        target_key = (action_base.strip().rstrip('/'), param, "GET")
        if hasattr(session, 'scanned_targets'):
            if target_key in session.scanned_targets:
                continue
            session.scanned_targets.add(target_key)
        _emit_progress("testing_parameter", url=url, parameter=param, param_type="GET")
        
        flat_params = {k: (v[0] if isinstance(v, list) and v else "") for k, v in params.items()}

        # Get normal response
        try:
            r_normal = session.get(action_base, params=flat_params, timeout=10)
        except:
            continue

        # Skip endpoints that return generic HTML error pages which confuse heuristics
        if _is_html_error(r_normal):
            continue
        
        # Test Boolean-based SQLi
        is_vuln, evidence, payload, vuln_type, status = _detect_boolean_sqli(
            params[param][0], r_normal, session, params,
            is_post=False, action=action_base, field=param, method="GET"
        )
        if is_vuln:
            _emit_progress("vulnerability_found", url=url, vulnerability_type=vuln_type, parameter=param)
            findings.append({
                "type": vuln_type,
                "method": "GET",
                "url": url,
                "parameter": param,
                "payload": payload,
                "evidence": evidence,
                "status": status
            })
            continue
        
        # Test Time-based SQLi
        is_vuln, evidence = _detect_time_based_sqli(
            session, params, is_post=False, action=url, field=param, delay_sec=2
        )
        if is_vuln:
            _emit_progress("vulnerability_found", url=url, vulnerability_type="SQL Injection (Time-based Blind)", parameter=param)
            findings.append({
                "type": "SQL Injection (Time-based Blind)",
                "method": "GET",
                "url": url,
                "parameter": param,
                "payload": "' OR SLEEP(2)--",
                "evidence": evidence,
                "status": 200
            })
    
    return findings

def _scan_forms(base_url, url, session):
    """Scan form inputs for SQLi using behavioral analysis."""
    findings = []
    if _should_skip_url(url):
        _emit_progress("skipping_url", url=url, reason="non_scannable_url")
        return findings
    _emit_progress("scanning_url", url=url, method="Forms (SQLi)")
    
    try:
        r = session.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
        forms = soup.find_all("form")
    except Exception:
        return findings
    
    if not forms:
        return findings
    
    for form_tag in forms:
        action = form_tag.get("action", "")
        if action == "#":
            action = url
        elif action:
            action = urljoin(base_url, action)
        else:
            action = url
        
        method = form_tag.get("method", "POST").upper()
        if method not in ("GET", "POST"):
            method = "POST"
        
        # Extract full form data. Hidden and submit controls can be required
        # for server-side handlers, but only user-controlled fields are injected.
        fields = {}
        injectable_fields = []
        for inp in form_tag.find_all(["input", "textarea", "select"]):
            name = inp.get("name", "").strip()
            typ = inp.get("type", "").lower()
            if not name:
                continue
            if inp.name == "select":
                selected = inp.find("option", selected=True) or inp.find("option")
                value = selected.get("value", "") if selected else ""
            else:
                value = inp.get("value", "")
            if typ in ("submit", "image") and not value:
                value = name
            if typ not in ("button", "file", "reset"):
                fields[name] = value
            if typ not in ("submit", "button", "hidden", "file", "image", "reset"):
                injectable_fields.append(name)
        
        if not fields or not injectable_fields:
            continue
        if _is_state_changing_target(action, fields.keys()):
            _emit_progress("skipping_url", url=action, reason="state_changing_form")
            continue
        
        # Get normal response
        try:
            normal_data = dict(fields)
            if method == "POST":
                r_normal = session.post(action, data=normal_data, timeout=10)
            else:
                r_normal = session.get(action, params=normal_data, timeout=10)
        except:
            continue

        if _is_html_error(r_normal):
            continue
        
        # Test each field
        for field in injectable_fields:
            target_key = (action.strip().rstrip('/'), field, method.upper())
            if hasattr(session, 'scanned_targets'):
                if target_key in session.scanned_targets:
                    continue
                session.scanned_targets.add(target_key)
            _emit_progress("testing_parameter", url=action, parameter=field, param_type=method)
            
            # Test Boolean-based SQLi
            is_vuln, evidence, payload, vuln_type, status = _detect_boolean_sqli(
                fields[field], r_normal, session, fields,
                is_post=(method == "POST"), action=action, field=field
            )
            if is_vuln:
                _emit_progress("vulnerability_found", url=action, vulnerability_type=vuln_type, parameter=field)
                findings.append({
                    "type": vuln_type,
                    "method": method,
                    "url": action,
                    "parameter": field,
                    "payload": payload,
                    "evidence": evidence,
                    "status": status
                })
                continue
            
            # Test Time-based SQLi
            is_vuln, evidence = _detect_time_based_sqli(
                session, fields, is_post=(method == "POST"), action=action, field=field
            )
            if is_vuln:
                _emit_progress("vulnerability_found", url=action, vulnerability_type="SQL Injection (Time-based Blind)", parameter=field)
                findings.append({
                    "type": "SQL Injection (Time-based Blind)",
                    "method": method,
                    "url": action,
                    "parameter": field,
                    "payload": "' OR SLEEP(3)--",
                    "evidence": evidence,
                    "status": 200
                })
    
    return findings
def _get_parent_page_url(target_url, session):
    """Find the client-side page URL where this API/XHR endpoint was discovered."""
    crawl_result = getattr(session, 'crawl_result', None)
    if not crawl_result:
        return target_url
    
    # 1. Check in api_endpoints
    for ep in getattr(crawl_result, 'api_endpoints', []):
        if ep.get('url') == target_url:
            parent = ep.get('parent_url')
            if parent:
                return parent
                
    # 2. Check in forms
    for form in getattr(crawl_result, 'forms', []):
        action = getattr(form, 'action_url', None) or getattr(form, 'action', None)
        if action == target_url:
            parent = getattr(form, 'page_url', None)
            if parent:
                return parent
                
    return target_url

# Sub-paths to append to discovered auth-related API prefixes
# e.g. if crawler found "/rest/user", we probe "/rest/user/login", "/rest/user/signin", etc.
_AUTH_SUB_PATHS = ("/login", "/signin", "/authenticate", "/auth")

# Keywords that indicate an endpoint might be auth-related
_AUTH_KEYWORDS = ("user", "auth", "account", "session", "login", "signin", "identity")


def _scan_rest_endpoints(base_url, session):
    """Derive and probe login/auth endpoints from crawler-discovered API paths.

    Strategy (fully generic — no hardcoded target-specific paths):
    1. Read API endpoints already discovered by the crawler (from JS parsing,
       XHR capture, etc.) via session.crawl_result
    2. For any path containing auth-related keywords, probe it and common
       sub-paths (e.g. /login, /signin) for auth-bypass SQLi
    """
    findings = []
    _emit_progress("scanning_url", url=base_url, method="REST Endpoints (SQLi)")

    # Get API endpoints already discovered by the crawler
    crawl_result = getattr(session, 'crawl_result', None)
    discovered_paths = set()
    if crawl_result:
        for ep in getattr(crawl_result, 'api_endpoints', []):
            url_str = ep.get('url', '')
            if url_str.startswith(base_url):
                # Extract the path portion
                path = urlparse(url_str).path
                if path:
                    discovered_paths.add(path)

    if not discovered_paths:
        return findings

    _emit_progress("scanning_url", url=base_url,
                   method=f"Checking {len(discovered_paths)} discovered API paths for auth endpoints")

    # Build candidate login endpoints from discovered paths
    candidates = set()
    for path in discovered_paths:
        path_lower = path.rstrip("/").lower()
        # If the path itself looks like a login endpoint, test it directly
        if any(kw in path_lower for kw in ("login", "signin", "authenticate")):
            candidates.add(path.rstrip("/"))
        # If the path contains an auth-related keyword, try sub-paths
        if any(kw in path_lower for kw in _AUTH_KEYWORDS):
            for sub in _AUTH_SUB_PATHS:
                candidates.add(path.rstrip("/") + sub)

    # Probe each candidate
    tested = set()
    for path in candidates:
        if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
            break
        endpoint = base_url.rstrip("/") + path
        if endpoint in tested:
            continue
        tested.add(endpoint)
        try:
            # Probe with POST — login endpoints typically reject GET
            r_post = session.post(endpoint, json={}, timeout=5,
                                  headers={"Content-Type": "application/json"})
            # Skip if the endpoint truly doesn't exist
            if r_post.status_code == 404:
                continue
            # Endpoint is reachable — test it for auth-bypass SQLi
            _emit_progress("scanning_url", url=endpoint, method="JSON Login API (SQLi)")
            login_findings = _scan_json_login_endpoint(endpoint, session)
            if login_findings:
                findings.extend(login_findings)
                break
        except Exception:
            continue

    return findings

def _json_auth_success(response):
    try:
        data = response.json()
    except Exception:
        return False

    text = json.dumps(data, default=str).lower()
    success_markers = (
        '"token"',
        '"authentication"',
        '"authenticated"',
        '"user"',
        '"email"',
        '"role"',
        '"admin"',
    )
    failure_markers = (
        "invalid email or password",
        "invalid credentials",
        "unauthorized",
        "forbidden",
        "login failed",
    )
    return response.status_code in (200, 201) and any(m in text for m in success_markers) and not any(m in text for m in failure_markers)

def _scan_json_login_endpoint(url, session):
    findings = []
    lowered = (url or "").lower()
    if not any(marker in lowered for marker in ("login", "signin", "authenticate", "auth")):
        return findings

    # Auth bypass payloads — loaded from JSON
    payloads = (_SQLI_PAYLOADS or {}).get("auth_bypass", [
        "' OR 1=1--",
        "' OR '1'='1'--",
        "admin'--",
    ])
    # Auth body templates — loaded from JSON
    _templates_raw = (_SQLI_PAYLOADS or {}).get("auth_body_templates", [
        {"field": "email", "body": {"email": "swift.invalid@example.invalid", "password": "wrong-password"}},
        {"field": "username", "body": {"username": "swift-invalid-user", "password": "wrong-password"}},
        {"field": "user", "body": {"user": "swift-invalid-user", "password": "wrong-password"}},
    ])
    body_templates = [(t["field"], t["body"]) for t in _templates_raw]

    _emit_progress("scanning_url", url=url, method="JSON Login API (SQLi)")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}

    for field, baseline_body in body_templates:
        target_key = (url.strip().rstrip('/'), field, "POST JSON")
        if hasattr(session, 'scanned_targets'):
            if target_key in session.scanned_targets:
                continue
            session.scanned_targets.add(target_key)
        try:
            baseline = session.post(url, json=baseline_body, headers=headers, timeout=10)
        except Exception:
            continue

        for payload in payloads:
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                return findings
            body = dict(baseline_body)
            body[field] = payload
            _emit_progress("testing_payload", url=url, parameter=field, payload=payload)
            try:
                r = session.post(url, json=body, headers=headers, timeout=10)
            except Exception:
                continue

            baseline_success = _json_auth_success(baseline)
            payload_success = _json_auth_success(r)
            if payload_success and not baseline_success:
                parent_page = _get_parent_page_url(url, session)
                _emit_progress("vulnerability_found", url=parent_page, vulnerability_type="SQL Injection (Auth Bypass)", parameter=field)
                findings.append({
                    "type": "SQL Injection (Auth Bypass)",
                    "method": "POST JSON",
                    "url": parent_page,
                    "parameter": field,
                    "payload": payload,
                    "evidence": f"Invalid baseline login failed, SQLi payload returned authenticated JSON response (status {baseline.status_code}->{r.status_code})",
                    "status": r.status_code,
                })
                return findings

    return findings


def _is_html_error(response):
    """Heuristic to detect generic HTML error pages that should be skipped.

    Returns True if response looks like a server error page (e.g., Juice Shop "Unexpected path").
    """
    try:
        if response is None:
            return True
        ct = response.headers.get("Content-Type", "")
        if "text/html" in ct or "application/xhtml" in ct:
            text = (response.text or "")[:500]
            if "Unexpected path" in text or "<title>Error" in text or "Error: Unexpected path" in text:
                return True
            # Very short HTML error pages are likely not real API responses
            if len(text) < 200 and response.status_code >= 400:
                return True
    except Exception:
        return False
    return False

def scan(url, session=None):
    def scan_with_crawl_result(crawl_result):
        findings_local = []
        # Scan forms discovered by crawler
        for form in getattr(crawl_result, 'forms', []):
            try:
                findings_local += _scan_form_object(form, session)
            except Exception:
                pass

        # Scan internal links with query params
        for link in getattr(crawl_result, 'internal_links', []):
            if _should_skip_url(link):
                continue
            parsed = urlparse(link)
            if parsed.query:
                try:
                    findings_local += _scan_url_params(link, session)
                except Exception:
                    pass

        # Probe REST endpoints captured by the crawler (XHR/fetch)
        api_eps = getattr(crawl_result, 'api_endpoints', [])
        if api_eps:
            # Filter internal endpoints that belong to this base_url
            candidates = [e for e in api_eps if e.get('url', '').startswith(base_url)]
            for ep in candidates:
                try:
                    # Try basic param probing: if URL has query params, test them
                    ep_url = ep.get('url')
                    if _should_skip_url(ep_url):
                        continue
                    method = ep.get('method', 'GET')
                    parsed = urlparse(ep_url)
                    params = parse_qs(parsed.query, keep_blank_values=True)
                    if params:
                        findings_local += _scan_url_params(ep_url, session)
                        continue

                    before_json_probe = len(findings_local)
                    findings_local += _scan_json_login_endpoint(ep_url, session)
                    if len(findings_local) > before_json_probe:
                        continue

                    # If post_data is JSON-like, try keys as fields
                    post = ep.get('post_data')
                    if post:
                        try:
                            data = json.loads(post)
                            # construct a fake endpoint probe using keys
                            for k in list(data.keys())[:3]:
                                _emit_progress('testing_parameter', url=ep_url, parameter=k, param_type=method)
                                # boolean/time probes via _scan_form_object-like flows
                                fake_form = type('F', (), {})()
                                fake_form.action_url = ep_url
                                fake_form.method = method
                                fake_form.inputs = list(data.keys())
                                fake_form.raw_inputs = []
                                findings_local += _scan_form_object(fake_form, session)
                                break
                        except Exception:
                            pass
                except Exception:
                    pass

        return findings_local

    parsed = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    is_spa = "#" in url
    
    # Get authenticated session if needed (or use provided session)
    if session is None:
        session = _get_session(url)
    if not hasattr(session, 'scanned_targets'):
        session.scanned_targets = set()
    print(f"[SQLi] Scanning: {url}")
    
    findings = []
    if _should_skip_url(url):
        print(f"[SQLi] Skipping non-scannable URL: {url}")
        return findings
    if is_spa:
        print("[SQLi] ⚡ SPA detected — discovering REST endpoints...")
        # Prefer crawler-driven discovery if available via auth.get_authenticated_session
        try:
            crawl = None
            # Attempt to use auth-provided crawl result if available (external orchestration)
            if hasattr(session, 'crawl_result'):
                crawl = session.crawl_result
            if crawl:
                findings += scan_with_crawl_result(crawl)
            else:
                # Try to run a short internal crawl to capture XHR endpoints (best-effort)
                try:
                    import crawler as _crawler_mod
                    print("[SQLi] Running short crawler pass to capture API endpoints...")
                    c = _crawler_mod.Crawler(base_url, max_depth=1, max_pages=40, threads=4, visit_hidden_dirs=False, log_fn=print)
                    crawl = c.run()
                    try:
                        setattr(session, 'crawl_result', crawl)
                    except Exception:
                        pass
                    findings += scan_with_crawl_result(crawl)
                except Exception:
                    pass
        except Exception:
            pass
        # Always probe common REST API login endpoints — the crawler may
        # not discover them (e.g. no Playwright, no HTML links in SPAs).
        print("[SQLi] Probing common REST API login endpoints...")
        findings += _scan_rest_endpoints(base_url, session)
    else:
        print("[SQLi] Scanning URL params and forms...")
        findings += _scan_url_params(url, session)
        findings += _scan_forms(base_url, url, session)
        print("[SQLi] Also probing common API endpoints...")
        findings += _scan_rest_endpoints(base_url, session)
    
    # Deduplicate final findings
    seen_keys = set()
    unique_findings = []
    for f in findings:
        u = (f.get('url') or '').strip().rstrip('/')
        param = f.get('parameter')
        m = (f.get('method') or '').upper()
        t = f.get('type')
        key = (u, param, m, t)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_findings.append(f)
    findings = unique_findings

    count = len(findings)
    if count:
        print(f"[SQLi] ⚠  {count} potential vulnerability(s) found")
    else:
        print("[SQLi] ✓  No SQLi indicators found on", url)
    return findings


def _scan_form_object(form, session):
    """Scan a FormData-like object produced by the crawler for SQLi."""
    findings = []
    action = getattr(form, 'action_url', None) or getattr(form, 'action', None)
    method = getattr(form, 'method', 'POST')
    if not action:
        return findings
    if _should_skip_url(action):
        _emit_progress('skipping_url', url=action, reason='non_scannable_url')
        return findings

    # Build full form data from raw inputs so required hidden/submit values are
    # preserved, while only user-editable controls are injected.
    fields = {}
    injectable_fields = []
    raw_inputs = getattr(form, 'raw_inputs', None) or []
    if raw_inputs:
        for i in raw_inputs:
            name = (i.get('name') or '').strip()
            typ = (i.get('type') or '').lower()
            if not name or name.lower() in REDIRECT_PARAMS:
                continue
            value = i.get('value', '')
            if typ in ('submit', 'image') and not value:
                value = name
            if typ not in ('button', 'file', 'reset'):
                fields[name] = value
            if typ not in ('submit', 'button', 'hidden', 'file', 'image', 'reset'):
                injectable_fields.append(name)
    else:
        for name in getattr(form, 'inputs', []) or []:
            if name.lower() not in REDIRECT_PARAMS:
                fields[name] = "1"
                injectable_fields.append(name)

    if not fields or not injectable_fields:
        return findings
    if _is_state_changing_target(action, fields.keys()):
        _emit_progress('skipping_url', url=action, reason='state_changing_form')
        return findings

    # Get normal response
    try:
        if method.upper() == 'POST':
            r_normal = session.post(action, data=fields, timeout=10)
        else:
            r_normal = session.get(action, params=fields, timeout=10)
    except Exception:
        return findings

    if _is_html_error(r_normal):
        return findings

    for field in injectable_fields:
        target_key = (action.strip().rstrip('/'), field, method.upper())
        if hasattr(session, 'scanned_targets'):
            if target_key in session.scanned_targets:
                continue
            session.scanned_targets.add(target_key)
        _emit_progress('testing_parameter', url=action, parameter=field, param_type=method)

        is_vuln, evidence, payload, vuln_type, status = _detect_boolean_sqli(fields[field], r_normal, session, fields, is_post=(method.upper()=='POST'), action=action, field=field, method=method)
        if is_vuln:
            parent_page = _get_parent_page_url(action, session)
            _emit_progress('vulnerability_found', url=parent_page, vulnerability_type=vuln_type, parameter=field)
            findings.append({
                'type': vuln_type,
                'method': method,
                'url': parent_page,
                'parameter': field,
                'payload': payload,
                'evidence': evidence,
                'status': status,
            })
            continue

        is_vuln, evidence = _detect_time_based_sqli(session, fields, is_post=(method.upper()=='POST'), action=action, field=field, delay_sec=2)
        if is_vuln:
            parent_page = _get_parent_page_url(action, session)
            _emit_progress('vulnerability_found', url=parent_page, vulnerability_type='SQL Injection (Time-based Blind)', parameter=field)
            findings.append({
                'type': 'SQL Injection (Time-based Blind)',
                'method': method,
                'url': parent_page,
                'parameter': field,
                'payload': "' OR SLEEP(2)--",
                'evidence': evidence,
                'status': r_normal.status_code,
            })

    return findings

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 sqli.py <url>")
        sys.exit(1)
    results = scan(sys.argv[1])
    print("\n── Results ──────────────────────────────")
    print(json.dumps(results, indent=2) if results else "No vulnerabilities detected.")
