#!/usr/bin/env python3
"""
app.py — SwiftScan backend
Runs on 127.0.0.1:5000 only (loopback, as per spec)
"""

import json
import threading
import datetime
import os
import sys

from flask import Flask, request, jsonify, send_from_directory, send_file, render_template_string
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room, leave_room

# Import scanning modules & crawler
sys.path.insert(0, os.path.dirname(__file__))
import sqli
import xss
import open_redirect
import file_upload
import dir_indexing
import auth
from crawler import Crawler

# Ensure static folder uses absolute path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(SCRIPT_DIR, "static")

app = Flask(__name__, static_folder=STATIC_DIR)
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True)
socketio = SocketIO(app, cors_allowed_origins="*", engineio_logger=False, logger=False)

# Add response headers to fix Safari compatibility
@app.after_request
def add_headers(response):
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
    response.headers['Cache-Control'] = 'no-cache, no-store, must-revalidate'
    return response

# ── In-memory scan store ─────────────────────────────────────────────────────

scans = {}  # scan_id -> scan record
active_clients = {}  # scan_id -> set of WebSocket client SIDs

def new_scan_id():
    import uuid
    return str(uuid.uuid4())[:8]

def _is_scannable_url(candidate):
    """Return False for transport/static/state URLs that waste scan time."""
    if not candidate:
        return False
    lowered = candidate.lower()
    skip_markers = (
        "socket.io",
        "sockjs",
        "websocket",
        "/ws/",
        "/static/",
        "/assets/",
        "logout",
        "setup.php",
        "security.php",
        "csrf",
    )
    if any(marker in lowered for marker in skip_markers):
        return False
    if lowered.endswith((
        ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
        ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
    )):
        return False
    return True

# ── WebSocket handlers ──────────────────────────────────────────────────────

@socketio.on("connect")
def handle_connect():
    pass

@socketio.on("join_scan")
def on_join_scan(data):
    scan_id = data.get("scan_id")
    if scan_id not in active_clients:
        active_clients[scan_id] = set()
    active_clients[scan_id].add(request.sid)
    join_room(scan_id)
    emit("status", {"message": "Connected to scan"})

@socketio.on("disconnect")
def handle_disconnect():
    for scan_id in list(active_clients.keys()):
        if request.sid in active_clients[scan_id]:
            active_clients[scan_id].discard(request.sid)
            if not active_clients[scan_id]:
                del active_clients[scan_id]

def _broadcast_progress(scan_id, event_type, **kwargs):
    """Broadcast progress to all connected clients for this scan"""
    if scan_id in active_clients and active_clients[scan_id]:
        socketio.emit("progress", {"event": event_type, **kwargs}, room=scan_id)

# ── Scan runner ───────────────────────────────────────────────────────────────

MODULE_MAP = {
    "sqli":          ("SQL Injection",         sqli.scan),
    "xss":           ("Cross-Site Scripting",  xss.scan),
    "open_redirect": ("Open Redirect",         open_redirect.scan),
    "file_upload":   ("Insecure File Upload",  file_upload.scan),
    "dir_indexing":  ("Directory Indexing",    dir_indexing.scan),
}

SEVERITY_MAP = {
    "SQL Injection (Error-based)":               "High",
    "SQL Injection (Time-based Blind)":          "High",
    "XSS (Reflected)":                           "High",
    "XSS (Reflected via form)":                  "High",
    "XSS (Reflected via REST)":                  "High",
    "XSS (Stored)":                              "Critical",
    "XSS (Stored — Angular template injection)": "Critical",
    "Open Redirect":                             "Medium",
    "Open Redirect (REST endpoint)":             "Medium",
    "Open Redirect (discovered link)":           "Medium",
    "Insecure File Upload":                      "High",
    "Directory Indexing":                        "Medium",
    "Sensitive File Exposure":                   "High",
}

REMEDIATION_MAP = {
    "SQL Injection":       "Use parameterised queries or prepared statements. Never concatenate user input into SQL strings. Apply input validation and least-privilege DB accounts.",
    "XSS":                 "Encode all output using context-aware escaping. Use a Content Security Policy (CSP) header. Validate and sanitise all user-supplied input.",
    "Open Redirect":       "Validate redirect destinations against a strict allowlist of trusted URLs. Never use raw user input as a redirect target.",
    "Insecure File Upload":"Validate file type by content (magic bytes), not filename or MIME header. Restrict allowed extensions. Store uploads outside the web root. Rename uploaded files.",
    "Directory Indexing":  "Disable directory listing in your web server configuration (Options -Indexes in Apache; autoindex off in Nginx). Restrict access to sensitive paths.",
    "Sensitive File":      "Remove sensitive files from the web root. Add them to .gitignore. Use environment variables for secrets instead of config files.",
}

def _get_remediation(vuln_type):
    for key, remedy in REMEDIATION_MAP.items():
        if key.lower() in vuln_type.lower():
            return remedy
    return "Review the affected endpoint and apply the principle of least privilege."

def _get_severity(finding):
    # Use finding's own severity field if present
    if "severity" in finding:
        return finding["severity"]
    for key, sev in SEVERITY_MAP.items():
        if finding.get("type", "").startswith(key):
            return sev
    return "Medium"

def run_scan(scan_id, url, modules):
    scan = scans[scan_id]
    scan["status"] = "running"
    scan["start_time"] = datetime.datetime.utcnow().isoformat()
    scan["log"] = []
    scan["findings"] = []
    seen_findings = set()

    def log(msg):
        scan["log"].append(msg)
    
    def progress_callback(event_type, **kwargs):
        _broadcast_progress(scan_id, event_type, **kwargs)
        # Also persist progress events into the scan log for debugging/verification
        try:
            # Short, human-friendly log entry
            log(f"[progress] {event_type}: {json.dumps(kwargs, default=str)}")
        except Exception:
            try:
                log(f"[progress] {event_type}: {str(kwargs)}")
            except Exception:
                pass

    log(f"SwiftScan started at {scan['start_time']}")
    log(f"Target: {url}")
    log(f"Modules: {', '.join(modules)}")
    log("=" * 50)

    # ── Phase 1: Discovery with Crawler ────────────────────────────────────────
    log("\n[Phase 1] Attack Surface Discovery...")
    try:
        session = auth.get_authenticated_session(url)  # Get auth session if needed
        crawler = Crawler(url, max_depth=5, max_pages=150, threads=5, log_fn=log, session=session)
        crawl_result = crawler.run()
        
        log(f"\n[Discovery] Found {len(crawl_result.pages_visited)} pages")
        log(f"[Discovery] Found {len(crawl_result.forms)} forms")
        log(f"[Discovery] Found {len(getattr(crawl_result, 'api_endpoints', []))} API endpoints")
        for ep in getattr(crawl_result, 'api_endpoints', [])[:10]:
            try:
                log(f"[Discovery] API endpoint: {ep.get('method', 'UNKNOWN')} {ep.get('url')}")
            except Exception:
                pass
        
        if crawl_result.spa_detected:
            log("[Discovery] ⚡ Single Page Application (SPA) detected")
        
        scan["discovered_pages"] = crawl_result.pages_visited
        scan["discovered_forms"] = [
            {
                "page_url": f.page_url,
                "action_url": f.action_url,
                "method": f.method,
                "inputs": f.inputs,
            }
            for f in crawl_result.forms
        ]
        scan["discovered_api_endpoints"] = [
            {
                "method": ep.get("method", "UNKNOWN"),
                "url": ep.get("url"),
                "resource_type": ep.get("resource_type"),
            }
            for ep in getattr(crawl_result, "api_endpoints", [])
        ]
        
    except Exception as e:
        log(f"[Discovery] Warning: crawler error: {str(e)}")
        crawl_result = None

    # ── Phase 2: Vulnerability Scanning ────────────────────────────────────────
    log("\n[Phase 2] Vulnerability Scanning...")

    # For SPAs: ONLY test base URL — crawler discovered all forms/endpoints via crawl_result
    # For traditional apps: test base + relevant pages with params
    if crawl_result and crawl_result.spa_detected:
        # SPA mode: test the base URL plus a small set of discovered client-side
        # routes (hash routes like #/login) so pages like the login view are
        # exercised even when the app is a single-page application.
        urls_to_scan = [url]
        try:
            extras = [p for p in crawl_result.pages_visited if p != url and _is_scannable_url(p)]
            # Limit the number of extra routes to avoid excessive duplicate probing
            extras = extras[:10]
            if extras:
                urls_to_scan.extend(extras)
                log(f"[Scanning] SPA detected — testing base URL + {len(extras)} discovered routes")
            else:
                log(f"[Scanning] SPA detected — testing base URL only (forms/endpoints via crawl_result)")
        except Exception:
            log(f"[Scanning] SPA detected — testing base URL only (forms/endpoints via crawl_result)")
    else:
        # Traditional app mode
        urls_to_scan = [url]
        if crawl_result:
            # 1) Pages with query params (likely candidates for param-based SQLi)
            param_pages = [
                p for p in crawl_result.pages_visited[:50]
                if '?' in p
                and _is_scannable_url(p)
                and not any(skip in p.lower() for skip in ['github', 'signup', 'login?return'])
            ]

            # 2) Form action URLs discovered by the crawler — these are the most
            #    important to test because forms often contain vulnerable inputs.
            form_actions = []
            try:
                for f in crawl_result.forms:
                    a = getattr(f, 'action_url', None) or getattr(f, 'action', None)
                    if a and _is_scannable_url(a) and a not in form_actions and a != url:
                        form_actions.append(a)
            except Exception:
                form_actions = []

            # 3) Internal links discovered (limited set) — exclude realtime/socket and static assets
            link_candidates = [
                l for l in crawl_result.internal_links
                if _is_scannable_url(l)
            ]

            # Combine candidates while preserving order and avoiding duplicates
            combined = []
            for lst in (form_actions, param_pages, link_candidates):
                for item in lst:
                    if _is_scannable_url(item) and item not in combined and item != url:
                        combined.append(item)

            # Limit the extras to a reasonable number to avoid overly long scans
            extras = combined[:30]
            if extras:
                urls_to_scan.extend(extras)
                log(f"[Scanning] Testing base URL + {len(extras)} discovered pages/forms")
            else:
                log(f"[Scanning] Testing base URL only")
        else:
            log(f"[Scanning] Testing base URL only")
    # Debug: log XSS-related URLs
    for u in urls_to_scan:
        if "xss" in u.lower() or "csp" in u.lower():
            log(f"[Scanning] — {u}")

    for module_key in modules:
        if module_key not in MODULE_MAP:
            continue
        
        # Check if stop was requested
        if scans[scan_id].get("stop_requested", False):
            log("\n[!] Scan stopped by user")
            break
        
        label, fn = MODULE_MAP[module_key]
        log(f"\n[{label}] Starting scan...")
        scan["current_module"] = label
        module_findings_count = 0
        
        # Set progress callback for this module
        if module_key == "xss":
            xss.set_progress_callback(progress_callback)
        elif module_key == "sqli":
            sqli.set_progress_callback(progress_callback)
        elif module_key == "open_redirect":
            open_redirect.set_progress_callback(progress_callback)
        elif module_key == "file_upload":
            file_upload.set_progress_callback(progress_callback)
        elif module_key == "dir_indexing":
            dir_indexing.set_progress_callback(progress_callback)
        
        # Attach stop check function to session so scanners can check for stop requests
        def make_stop_checker(sid):
            def should_stop():
                return scans[sid].get("stop_requested", False)
            return should_stop
        
        session.should_stop_scan = make_stop_checker(scan_id)
        
        try:
            for scan_url in urls_to_scan:
                try:
                    if not _is_scannable_url(scan_url):
                        continue
                    # Check if stop was requested
                    if scans[scan_id].get("stop_requested", False):
                        log("\n[!] Scan stopped by user")
                        break
                    
                    # Skip redirect URLs for non-open_redirect modules
                    if module_key != "open_redirect" and "/redirect" in scan_url.lower():
                        continue
                    
                    # Pass the session (which has crawl_result attached) to the scanner
                    results = fn(scan_url, session=session)
                    if results:
                        log(f"[{label}] {scan_url}: {len(results)} finding(s)")
                        for f in results:
                            f["severity"] = _get_severity(f)
                            f["remediation"] = _get_remediation(f.get("type", ""))
                            f["module"] = label
                            
                            u = (f.get('url') or '').strip().rstrip('/')
                            param = f.get('parameter')
                            m = (f.get('method') or '').upper()
                            t = f.get('type')
                            key = (u, param, m, t)
                            if key not in seen_findings:
                                seen_findings.add(key)
                                scan["findings"].append(f)
                                module_findings_count += 1
                    else:
                        # Log URLs with 0 findings for debugging
                        if "vulnerabilities" in scan_url and any(x in scan_url for x in ["xss", "csp"]):
                            log(f"[{label}] {scan_url}: 0 finding(s)")
                except Exception as e:
                    log(f"[{label}] ⚠  Error scanning {scan_url}: {str(e)}")
            
            log(f"[{label}] Done — {module_findings_count} total finding(s)")
        except Exception as e:
            log(f"[{label}] Error: {str(e)}")

    scan["status"] = "complete"
    scan["end_time"] = datetime.datetime.utcnow().isoformat()
    scan["current_module"] = None
    
    if scans[scan_id].get("stop_requested", False):
        log("\nScan stopped. Partial results available.")
    else:
        log(f"\nScan complete. {len(scan['findings'])} total finding(s).")

# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        return f"Error: index.html not found at {index_path}", 500
    return send_file(index_path, mimetype='text/html')

@app.route("/static/<path:filename>")
def serve_static(filename):
    file_path = os.path.join(STATIC_DIR, filename)
    if not os.path.exists(file_path):
        return "File not found", 404
    if filename.endswith('.css'):
        return send_file(file_path, mimetype='text/css')
    elif filename.endswith('.js'):
        return send_file(file_path, mimetype='application/javascript')
    else:
        return send_file(file_path)


@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.json
    url = data.get("url", "").strip()
    modules = data.get("modules", list(MODULE_MAP.keys()))
    agreed = data.get("terms_agreed", False)

    if not agreed:
        return jsonify({"error": "You must agree to the Terms of Use."}), 400
    if not url or not url.startswith(("http://", "https://")):
        return jsonify({"error": "Invalid URL. Must start with http:// or https://"}), 400

    scan_id = new_scan_id()
    scans[scan_id] = {
        "id": scan_id,
        "url": url,
        "modules": modules,
        "status": "queued",
        "findings": [],
        "log": [],
        "current_module": None,
        "start_time": None,
        "end_time": None,
        "stop_requested": False,
    }

    t = threading.Thread(target=run_scan, args=(scan_id, url, modules), daemon=True)
    t.start()

    return jsonify({"scan_id": scan_id})

@app.route("/api/scan/<scan_id>", methods=["GET"])
def get_scan(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scans[scan_id])

@app.route("/api/scan/<scan_id>/stop", methods=["POST"])
def stop_scan(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404
    
    scan = scans[scan_id]
    if scan["status"] == "complete":
        return jsonify({"error": "Scan already completed"}), 400
    
    scan["stop_requested"] = True
    return jsonify({"status": "stop_requested"})

@app.route("/api/scans", methods=["GET"])
def list_scans():
    summary = []
    for s in scans.values():
        summary.append({
            "id": s["id"],
            "url": s["url"],
            "status": s["status"],
            "findings_count": len(s["findings"]),
            "start_time": s["start_time"],
            "end_time": s["end_time"],
        })
    return jsonify(sorted(summary, key=lambda x: x["start_time"] or "", reverse=True))

@app.route("/api/scan/<scan_id>/report", methods=["GET"])
def download_report(scan_id):
    if scan_id not in scans:
        return jsonify({"error": "Scan not found"}), 404

    scan = scans[scan_id]
    if scan["status"] != "complete":
        return jsonify({"error": "Scan not complete yet"}), 400

    from report import generate_pdf
    pdf_path = generate_pdf(scan)
    return send_file(pdf_path, as_attachment=True,
                     download_name=f"swiftscan_report_{scan_id}.pdf",
                     mimetype="application/pdf")

if __name__ == "__main__":
    os.makedirs("static", exist_ok=True)
    print("SwiftScan running on http://127.0.0.1:5000")
    socketio.run(app, host="127.0.0.1", port=5000, debug=False, allow_unsafe_werkzeug=True)
