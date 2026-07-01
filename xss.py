#!/usr/bin/env python3
"""
xss.py — XSS vulnerability scanner
Detects: Reflected XSS, Stored XSS (including Angular template injection bypass)
Handles: SPAs, CAPTCHA-protected endpoints, JSON APIs
"""

import os
import requests
import json
import sys
import time
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from bs4 import BeautifulSoup
import auth

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

# ── Load payloads from JSON file ─────────────────────────────────────────────

def _load_xss_payloads():
    """Load XSS payloads from payloads/xss_payloads.json on disk."""
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(script_dir, "payloads", "xss_payloads.json")
        with open(path, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"[XSS] Warning: Could not load xss_payloads.json: {e}. Using fallback payloads.")
        return None

_XSS_PAYLOADS = _load_xss_payloads()

# ── Payloads ────────────────────────────────────────────────────────────

HTML_PAYLOADS = (
    _XSS_PAYLOADS.get("html_payloads", [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        '"><script>alert(1)</script>',
        "'><img src=x onerror=alert(1)>",
    ]) if _XSS_PAYLOADS else [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        '"><script>alert(1)</script>',
        "'><img src=x onerror=alert(1)>",
    ]
)

ANGULAR_PAYLOADS = (
    _XSS_PAYLOADS.get("angular_payloads", [
        "{{constructor.constructor('alert(1)')()}}",
        "{{7*7}}",
        "{{'a'.constructor.prototype.charAt=[].join;$eval('x=alert(1)')}}",
    ]) if _XSS_PAYLOADS else [
        "{{constructor.constructor('alert(1)')()}}",
        "{{7*7}}",
        "{{'a'.constructor.prototype.charAt=[].join;$eval('x=alert(1)')}}",
    ]
)

# Non-injectable field names — skip these regardless of their type attribute
NON_INJECTABLE_NAMES = {
    "submit", "btn", "button", "reset", "cancel", "action",
    "csrf", "csrftoken", "_token", "__requestverificationtoken",
}

# Non-injectable field types
NON_INJECTABLE_TYPES = {"submit", "button", "image", "reset", "hidden", "file"}

STATE_CHANGING_PATH_HINTS = (
    "logout",
    "setup",
    "security",
    "csrf",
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

# REST endpoints are discovered by the crawler (XHR/fetch capture). Hardcoded SPA lists removed.

# ── Session ──────────────────────────────────────────────────────────────────

_browser_instance = None
_progress_callback = None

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
            print(f"[XSS] Progress callback error: {e}")

def _get_browser():
    """Get or create a shared browser instance for DOM XSS detection"""
    global _browser_instance
    if not PLAYWRIGHT_AVAILABLE:
        return None
    try:
        if _browser_instance is None:
            _playwright = sync_playwright().start()
            _browser_instance = _playwright.chromium.launch(
                headless=True, 
                args=["--no-sandbox", "--disable-dev-shm-usage"]
            )
        return _browser_instance
    except Exception as e:
        print(f"[XSS] ⚠  Could not initialize browser: {e}")
        return None

def _close_browser():
    """Clean up browser instance"""
    global _browser_instance
    try:
        if _browser_instance:
            _browser_instance.close()
            _browser_instance = None
    except Exception:
        pass

def _get_session(url):
    session = auth.get_authenticated_session(url)
    session.headers.update({"User-Agent": "Mozilla/5.0 (XSS-Scanner/1.0)"})
    return session

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "Mozilla/5.0 (XSS-Scanner/1.0)"})

# ── CAPTCHA solver ───────────────────────────────────────────────────────────

def fetch_captcha(base_url, session=None):
    if session is None:
        session = requests.Session()
    try:
        r = session.get(f"{base_url}/rest/captcha/", timeout=10)
        data = r.json()
        return data["captchaId"], str(eval(data["captcha"]))
    except Exception:
        return None, None

# ── Detection helpers ────────────────────────────────────────────────────────

def _payload_reflected_exact(payload, response_text):
    """
    Only flag if the EXACT full payload appears in the response.
    Never use substring matching — that causes false positives on SPAs
    where <script tags appear in the page's own JS bundle includes.
    """
    return payload in response_text

def _has_blocking_csp_header(response):
    """
    Check if response has a CSP that blocks inline script execution.
    If CSP forbids inline scripts, the captured payload won't execute.
    """
    csp = response.headers.get('Content-Security-Policy', '').lower()
    # Blocking CSP: has script-src, allows 'self' only (no 'unsafe-inline')
    return (
        'script-src' in csp and 
        "'self'" in csp and 
        "'unsafe-inline'" not in csp
    )

def _has_angular(response_text):
    """
    Check if Angular framework is present and initialized on the page.
    Angular payloads only execute if Angular is actually running.
    """
    return (
        'ng-app' in response_text or
        'data-ng-app' in response_text or
        'window.angular' in response_text or
        'angular.js' in response_text or
        'angular.min.js' in response_text or
        '>ng-' in response_text  # ng-controller, ng-init, etc.
    )

def _marker_in_json(marker, data):
    if isinstance(data, str):
        return marker in data
    if isinstance(data, dict):
        return any(_marker_in_json(marker, v) for v in data.values())
    if isinstance(data, list):
        return any(_marker_in_json(marker, item) for item in data)
    return False

def _check_stored(base_url, endpoint_path, marker, session=None):
    if session is None:
        session = requests.Session()
    try:
        r = session.get(f"{base_url}{endpoint_path}", timeout=10)
        try:
            return _marker_in_json(marker, r.json())
        except Exception:
            return marker in r.text
    except Exception:
        return False

def _is_injectable_field(name, field_type):
    """Return True only if this field is worth injecting into."""
    if not name:
        return False
    if name.lower() in NON_INJECTABLE_NAMES:
        return False
    if field_type.lower() in NON_INJECTABLE_TYPES:
        return False
    return True

def _is_state_changing_target(url, fields=None):
    path = urlparse(url or "").path.lower()
    if any(hint in path for hint in STATE_CHANGING_PATH_HINTS):
        return True
    for name in fields or []:
        lname = name.lower()
        if any(hint in lname for hint in STATE_CHANGING_FIELD_HINTS):
            return True
    return False

def _field_value(tag):
    if tag.name == "select":
        selected = tag.find("option", selected=True) or tag.find("option")
        return selected.get("value", "") if selected else ""
    return tag.get("value", "")

def _payload_fits_field(payload, tag):
    try:
        maxlength = tag.get("maxlength")
        return not maxlength or len(payload) <= int(maxlength)
    except Exception:
        return True

def _build_form_submission(form):
    fields = {}
    injectable = []
    submit_added = False

    for inp in form.find_all(["input", "textarea", "select"]):
        name = (inp.get("name") or "").strip()
        if not name:
            continue
        ftype = (inp.get("type") or ("select" if inp.name == "select" else "text")).lower()
        value = _field_value(inp)

        if ftype in ("button", "image", "reset", "file"):
            continue

        if ftype == "submit":
            label = (value or name).lower()
            if submit_added or "clear" in label or "delete" in label or "reset" in label:
                continue
            fields[name] = value or name
            submit_added = True
            continue

        fields[name] = value
        if _is_injectable_field(name, ftype):
            injectable.append((name, inp))

    return fields, injectable

# ── Scanners ─────────────────────────────────────────────────────────────────

def _scan_url_params(url, session=None):
    if session is None:
        session = SESSION
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return findings

    _emit_progress("scanning_url", url=url, method="GET params")
    
    for param in params:
        _emit_progress("testing_parameter", url=url, parameter=param, param_type="GET")
        for i, payload in enumerate(HTML_PAYLOADS + ANGULAR_PAYLOADS):
            # Check if stop was requested
            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                break
            test_params = {k: v[0] for k, v in params.items()}
            test_params[param] = payload
            test_url = urlunparse(parsed._replace(query=urlencode(test_params)))
            try:
                _emit_progress("testing_payload", 
                    url=url, 
                    parameter=param, 
                    payload=payload[:50],  # Truncate for display
                    payload_index=i,
                    total_payloads=len(HTML_PAYLOADS + ANGULAR_PAYLOADS)
                )
                r = session.get(test_url, timeout=10)
                if _payload_reflected_exact(payload, r.text):
                    # If restrictive CSP is present, payload won't execute
                    if _has_blocking_csp_header(r):
                        continue
                    # Angular payloads only execute if Angular is present
                    if payload.startswith('{{') and not _has_angular(r.text):
                        continue
                    
                    finding = {
                        "type":      "XSS (Reflected)",
                        "method":    "GET param",
                        "url":       test_url,
                        "parameter": param,
                        "payload":   payload,
                        "evidence":  "Exact payload found unescaped in response",
                        "status":    r.status_code,
                    }
                    findings.append(finding)
                    _emit_progress("vulnerability_found", 
                        url=url,
                        vulnerability_type="XSS (Reflected)",
                        parameter=param,
                        payload=payload
                    )
                    # Vulnerability detected — skip remaining payloads for this parameter
                    break
            except requests.RequestException:
                pass
    return findings





def _scan_dom_xss_browser(url, session=None):
    """Test for DOM-based XSS using headless browser execution"""
    if not PLAYWRIGHT_AVAILABLE:
        return []
    
    browser = _get_browser()
    if not browser:
        return []
    
    findings = []
    parsed = urlparse(url)
    
    _emit_progress("scanning_url", url=url, method="DOM XSS (Browser)")
    
    for i, payload in enumerate(HTML_PAYLOADS + ANGULAR_PAYLOADS):
        # Check if stop was requested
        if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
            break
        test_url = urlunparse(parsed._replace(fragment=payload))
        _emit_progress("testing_payload",
            url=url,
            parameter="hash",
            payload=payload[:50],
            payload_index=i,
            total_payloads=len(HTML_PAYLOADS + ANGULAR_PAYLOADS)
        )
        context = None
        try:
            context = browser.new_context()
            page = context.new_page()
            
            # Track if an alert dialog is triggered - this is the proof of execution
            dialog_detected = False
            def handle_dialog(dialog):
                nonlocal dialog_detected
                dialog_detected = True
                dialog.dismiss()  # Close the dialog
            
            page.on("dialog", handle_dialog)
            
            try:
                page.goto(test_url, timeout=2000)
            except:
                pass  # Page load timeout is ok, payload might still execute
            
            page.wait_for_timeout(300)  # Wait for JS execution
            
            # Only report if we actually detected an alert dialog (proof of execution)
            if dialog_detected:
                if context:
                    context.close()
                
                finding = {
                    "type":      "XSS (DOM)",
                    "method":    "Hash fragment (Browser)",
                    "url":       test_url,
                    "parameter": "hash",
                    "payload":   payload,
                    "evidence":  "Payload executed in browser (alert dialog triggered)",
                    "status":    200,
                }
                findings.append(finding)
                _emit_progress("vulnerability_found",
                    url=url,
                    vulnerability_type="XSS (DOM)",
                    parameter="hash",
                    payload=payload
                )
                # Found DOM XSS — stop testing further payloads for this URL
                break
            else:
                if context:
                    context.close()
                
        except Exception as e:
            if context:
                try:
                    context.close()
                except:
                    pass
    
    return findings


def _scan_forms(base_url, url, session=None):
    if session is None:
        session = SESSION
    findings = []
    try:
        r = session.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
    except Exception:
        return findings

    _emit_progress("scanning_url", url=url, method="Forms")
    
    for form in soup.find_all("form"):
        # Handle form action: if action="#", submit to same page; otherwise use action URL
        form_action = form.get("action", "")
        if form_action == "#" or form_action == "":
            action_url = url  # Submit to same page
        else:
            action_url = urljoin(base_url, form_action)
        
        method = form.get("method", "get").upper()

        inputs, injectable_fields = _build_form_submission(form)

        if not inputs or not injectable_fields:
            continue
        if _is_state_changing_target(action_url, inputs.keys()):
            _emit_progress("skipping_url", url=action_url, reason="state_changing_form")
            continue

        for field, field_tag in injectable_fields:
            _emit_progress("testing_parameter", url=action_url, parameter=field, param_type=method)
            for i, payload in enumerate(HTML_PAYLOADS + ANGULAR_PAYLOADS):
                # Check if stop was requested
                if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                    break
                if not _payload_fits_field(payload, field_tag):
                    continue
                data = dict(inputs)
                data[field] = payload
                try:
                    _emit_progress("testing_payload",
                        url=action_url,
                        parameter=field,
                        payload=payload[:50],
                        payload_index=i,
                        total_payloads=len(HTML_PAYLOADS + ANGULAR_PAYLOADS)
                    )
                    if method == "POST":
                        r = session.post(action_url, data=data, timeout=10)
                    else:
                        r = session.get(action_url, params=data, timeout=10)

                    # EXACT match only — no substring/partial matching
                    reflected = False
                    stored = False
                    
                    if _payload_reflected_exact(payload, r.text):
                        # If restrictive CSP is present, payload won't execute
                        if not _has_blocking_csp_header(r):
                            # Angular payloads only execute if Angular is present
                            if payload.startswith('{{') and not _has_angular(r.text):
                                reflected = False
                            else:
                                reflected = True
                    
                    # ── Stored: also check persistence ────
                    if method == "POST":
                        try:
                            time.sleep(0.5)  # Wait for backend to process storage
                            r_refetch = session.get(action_url, timeout=10)
                            if _payload_reflected_exact(payload, r_refetch.text):
                                # If restrictive CSP is present, payload won't execute
                                if not _has_blocking_csp_header(r_refetch):
                                    # Angular payloads only execute if Angular is present
                                    if (payload.startswith('{{') and not _has_angular(r_refetch.text)):
                                        stored = False
                                    else:
                                        stored = True
                        except requests.RequestException:
                            pass
                    
                    # Report findings (stored takes precedence over reflected)
                    if stored:
                        finding = {
                            "type":      "XSS (Stored via form)",
                            "method":    method,
                            "url":       action_url,
                            "parameter": field,
                            "payload":   payload,
                            "evidence":  "Payload persisted after form submission",
                            "status":    r_refetch.status_code,
                        }
                        findings.append(finding)
                        _emit_progress("vulnerability_found",
                            url=action_url,
                            vulnerability_type="XSS (Stored via form)",
                            parameter=field,
                            payload=payload
                        )
                        # Stored XSS confirmed — skip remaining payloads for this field
                        break
                    elif reflected:
                        finding = {
                            "type":      "XSS (Reflected via form)",
                            "method":    method,
                            "url":       action_url,
                            "parameter": field,
                            "payload":   payload,
                            "evidence":  "Exact payload found unescaped in response",
                            "status":    r.status_code,
                        }
                        findings.append(finding)
                        _emit_progress("vulnerability_found",
                            url=action_url,
                            vulnerability_type="XSS (Reflected via form)",
                            parameter=field,
                            payload=payload
                        )
                        # Reflected XSS confirmed — skip remaining payloads for this field
                        break
                except requests.RequestException:
                    pass
    return findings


def _scan_rest_endpoints(base_url, session=None, endpoints=None):
    """Probe REST endpoints discovered by the crawler (if provided).

    `endpoints` should be a list of dicts with `url`, `method` and optional `post_data`.
    Tests both GET query parameters and POST JSON body fields for XSS.
    """
    if session is None:
        session = SESSION
    findings = []

    if not endpoints:
        return findings

    for ep in endpoints:
        try:
            url = ep.get('url')
            method = ep.get('method', 'GET')
            parsed = urlparse(url)
            params = parse_qs(parsed.query, keep_blank_values=True)

            # If query params exist, test them via the URL param scanner
            if params:
                findings += _scan_url_params(url, session)
                continue

            # If we captured post_data that looks like JSON, try all fields (no break)
            post = ep.get('post_data')
            if post:
                try:
                    data = json.loads(post)
                    # FIX: removed `break` — test ALL fields, not just the first one
                    for field in list(data.keys())[:5]:
                        _emit_progress('testing_parameter', url=url, parameter=field, param_type=method)
                        for i, payload in enumerate(HTML_PAYLOADS + ANGULAR_PAYLOADS):
                            if hasattr(session, 'should_stop_scan') and session.should_stop_scan():
                                break
                            body = dict(data)
                            body[field] = payload
                            _emit_progress('testing_payload', url=url, parameter=field,
                                           payload=payload[:50], payload_index=i,
                                           total_payloads=len(HTML_PAYLOADS + ANGULAR_PAYLOADS))
                            try:
                                r = session.post(url, json=body,
                                                 headers={'Content-Type': 'application/json'},
                                                 timeout=10)
                                if _payload_reflected_exact(payload, r.text):
                                    if not _has_blocking_csp_header(r):
                                        if payload.startswith('{{') and not _has_angular(r.text):
                                            continue
                                        findings.append({
                                            'type':      'XSS (Reflected via REST)',
                                            'method':    f'POST JSON ({field})',
                                            'url':       url,
                                            'parameter': field,
                                            'payload':   payload,
                                            'evidence':  'Exact payload reflected in JSON API response',
                                            'status':    r.status_code,
                                        })
                                        _emit_progress('vulnerability_found',
                                            url=url,
                                            vulnerability_type='XSS (Reflected via REST)',
                                            parameter=field, payload=payload)
                                        break
                            except Exception:
                                pass
                except Exception:
                    pass
        except Exception:
            pass

    return findings

# ── Main entry ───────────────────────────────────────────────────────────────

def scan(url, session=None):
    parsed   = urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    is_spa   = "#" in url
    if session is None:
        session  = _get_session(url)

    print(f"[XSS] Scanning: {url}")
    findings = []

    if is_spa:
        print("[XSS] ⚡ SPA detected — probing REST endpoints + DOM XSS")
        endpoints = None
        if hasattr(session, 'crawl_result') and getattr(session, 'crawl_result'):
            endpoints = getattr(session.crawl_result, 'api_endpoints', None)
        # FIX: probe REST/XHR endpoints for XSS
        findings += _scan_rest_endpoints(base_url, session, endpoints=endpoints)
        # FIX: also run DOM-based XSS browser testing on the SPA URL (and known routes)
        # This catches hash-route based DOM XSS that REST probing misses.
        spa_routes = [url]
        if hasattr(session, 'crawl_result') and getattr(session, 'crawl_result'):
            visited = getattr(session.crawl_result, 'pages_visited', [])
            extras = [p for p in visited if p != url and '#' in p][:5]
            spa_routes.extend(extras)
        for route in spa_routes:
            findings += _scan_dom_xss_browser(route, session)
    else:
        findings += _scan_url_params(url, session)
        findings += _scan_dom_xss_browser(url, session)
        findings += _scan_forms(base_url, url, session)

    count = len(findings)
    if count:
        print(f"[XSS] ⚠  {count} potential vulnerability(s) found")
    else:
        print("[XSS] ✓  No XSS indicators found")

    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 xss.py <url>")
        sys.exit(1)

    try:
        results = scan(sys.argv[1])
        print("\n── Results ──────────────────────────────")
        if results:
            print(json.dumps(results, indent=2))
        else:
            print("No vulnerabilities detected.")
    finally:
        _close_browser()
