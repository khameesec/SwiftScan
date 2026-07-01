#!/usr/bin/env python3
"""
crawler.py — SwiftScan Attack Surface Crawler
Discovers internal links, forms, and API endpoints via HTML extraction and dynamic rendering.
Proper link-discovery crawler without hidden-dir bruteforcing.
"""

import requests
import warnings
import logging
import auth
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, urlunparse, urldefrag, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional
import threading
import re

STATE_CHANGING_PATH_HINTS = (
    "logout",
    "setup",
    "security",
    "csrf",
)

NOISE_URL_MARKERS = (
    "socket.io",
    "sockjs",
    "websocket",
    "/ws/",
    "/static/",
    "/assets/",
)

STATIC_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".zip",
)

# Optional Playwright rendering for SPA extraction
try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except Exception:
    sync_playwright = None
    PLAYWRIGHT_AVAILABLE = False

# Suppress SSL warnings globally (verify=False is intentional for lab use)
warnings.filterwarnings("ignore", message="Unverified HTTPS request")
logging.getLogger("urllib3").setLevel(logging.ERROR)

# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class FormData:
    """Structured form data extracted from a page — ready to feed into SQLi/XSS modules."""
    page_url:   str
    action_url: str
    method:     str          # "GET" or "POST"
    inputs:     list[str]    # list of input field names
    raw_inputs: list[dict]   # [{"name": ..., "type": ..., "value": ...}]


@dataclass
class CrawlResult:
    """Complete result returned by Crawler.run()"""
    base_url:          str
    pages_visited:     list[str]            = field(default_factory=list)
    forms:             list[FormData]       = field(default_factory=list)
    internal_links:    list[str]            = field(default_factory=list)
    errors:            list[str]            = field(default_factory=list)
    spa_detected:      bool                 = False
    api_endpoints:     list[dict]           = field(default_factory=list)  # captured XHR/fetch endpoints


# ── Crawler ──────────────────────────────────────────────────────────────────

class Crawler:
    """
    Proper link-discovery crawler: BFS through internal HTML pages,
    extracting all links from HTML, attributes, and JavaScript.
    Uses Playwright for dynamic JS rendering and XHR/fetch capture.

    Usage:
        crawler = Crawler("https://target.com", max_depth=3, max_pages=100, threads=10)
        result  = crawler.run()
        for page in result.pages_visited:
            print(page)
        for form in result.forms:
            print(f"Form: {form.action_url} ({form.method})")
    """

    DEFAULT_HEADERS = {
        "User-Agent": "Mozilla/5.0 (SwiftScan/1.0; +https://swiftscan.local)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }

    def __init__(
        self,
        base_url:   str,
        max_depth:  int  = 3,
        max_pages:  int  = 100,
        threads:    int  = 10,
        timeout:    int  = 8,
        log_fn      = None,   # optional callable(str) for live progress reporting
        session     = None,   # optional authenticated session
    ):
        parsed = urlparse(base_url)
        # Normalise: strip fragment, ensure trailing path exists
        self.base_url   = urlunparse(parsed._replace(fragment="", query=""))
        # Origin = scheme + netloc (used for relative URL resolution)
        self.origin     = f"{parsed.scheme}://{parsed.netloc}"
        self.target_host = parsed.netloc.lower()            # locked domain
        self.max_depth  = max_depth
        self.max_pages  = max_pages
        self.threads    = threads
        self.timeout    = timeout
        self.log        = log_fn or (lambda msg: None)      # swallow logs if no fn given

        # Shared mutable state — all guarded by _lock
        self._lock          = threading.Lock()
        self._visited_urls  = set()                         # normalised URLs already fetched
        self._visited_forms = set()                         # (action_url, method) already parsed
        self._queue         = []                            # [(url, depth)]
        self._result        = CrawlResult(base_url=self.base_url)
        self._rendered_urls  = set()                         # pages already rendered by Playwright

        # Seed the queue
        self._enqueue(self.base_url, depth=0)

        # Use provided session or create authenticated one
        if session is not None:
            self._session = session
        else:
            self._session = auth.get_authenticated_session(base_url)
        self._session.headers.update(self.DEFAULT_HEADERS)
        self._session.max_redirects = 5

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self) -> CrawlResult:
        """
        Execute the full crawl: BFS page crawl + Playwright rendering for dynamic link extraction.
        Returns a CrawlResult ready to be consumed by scan modules.
        """
        self.log(f"[Crawler] Starting crawl of {self.base_url}")
        self.log(f"[Crawler] Limits: max_depth={self.max_depth}, max_pages={self.max_pages}, threads={self.threads}")

        # Phase 1: BFS crawl using thread pool — discovers static links and forms
        self._crawl_phase()

        # Phase 2: optional render pass for SPA/dynamic extraction
        if PLAYWRIGHT_AVAILABLE:
            try:
                self.log("[Crawler] Playwright available — rendering pages to extract dynamic links/XHR/fetch...")
                self._render_phase()
            except Exception as e:
                self.log(f"[Crawler] Playwright render pass failed: {e}")

        # Phase 3: Second BFS crawl pass to visit dynamically discovered links
        with self._lock:
            queued = len(self._queue)
        if queued > 0:
            self.log(f"[Crawler] Running second crawl pass for {queued} newly discovered routes...")
            self._crawl_phase()

        # Phase 4: Render newly discovered pages (e.g. #/login) and interact
        # with their forms to capture the API endpoints they submit to
        if PLAYWRIGHT_AVAILABLE:
            new_pages = [p for p in self._result.pages_visited if p not in self._rendered_urls]
            if new_pages:
                try:
                    self.log(f"[Crawler] Rendering {len(new_pages)} newly discovered pages...")
                    self._render_phase()
                except Exception as e:
                    self.log(f"[Crawler] Second render pass failed: {e}")

        self.log(f"[Crawler] Done — {len(self._result.pages_visited)} pages, "
                 f"{len(self._result.forms)} forms, "
                 f"{len(self._result.internal_links)} unique links found")
        # Attach crawl result to session so scanners can reuse discovered endpoints
        try:
            setattr(self._session, 'crawl_result', self._result)
        except Exception:
            pass
        return self._result

    # ── Phase 1: BFS page crawl ───────────────────────────────────────────────

    def _crawl_phase(self):
        """
        BFS across internal pages. Workers pull from _queue, parse HTML,
        and enqueue newly discovered links. Stops when queue is empty,
        max_pages is reached, or all futures are done.
        """
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {}

            def submit_pending():
                """Submit as many queued URLs as slots allow."""
                with self._lock:
                    while self._queue and len(futures) < self.threads * 2:
                        url, depth = self._queue.pop(0)
                        if url not in futures.values():
                            f = executor.submit(self._fetch_and_parse, url, depth)
                            futures[f] = url

            submit_pending()

            while futures:
                done = list(as_completed(futures, timeout=self.timeout + 2))
                for future in done:
                    futures.pop(future, None)
                    try:
                        future.result()
                    except Exception as e:
                        with self._lock:
                            self._result.errors.append(str(e))
                submit_pending()

                # Safety valve: stop if we've hit page limit
                with self._lock:
                    if len(self._result.pages_visited) >= self.max_pages:
                        self.log(f"[Crawler] max_pages ({self.max_pages}) reached — stopping crawl")
                        executor.shutdown(wait=False, cancel_futures=True)
                        return

    def _fetch_and_parse(self, url: str, depth: int):
        """
        Worker: fetch one URL, extract links and forms, enqueue new links.
        Runs in a thread — all shared state access is locked.
        """
        # Double-check limits inside the worker
        with self._lock:
            if len(self._result.pages_visited) >= self.max_pages:
                return
            if url in self._visited_urls:
                return
            self._visited_urls.add(url)

        self.log(f"[Crawler]   Fetching ({depth}) {url}")

        try:
            response = self._session.get(
                url,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True,
            )
        except requests.exceptions.SSLError:
            # Retry without verify (already False, so this catches cert chain errors)
            try:
                response = self._session.get(url, timeout=self.timeout, verify=False)
            except Exception as e:
                with self._lock:
                    self._result.errors.append(f"SSL error on {url}: {e}")
                return
        except requests.exceptions.ConnectionError as e:
            with self._lock:
                self._result.errors.append(f"Connection error on {url}: {e}")
            return
        except requests.exceptions.Timeout:
            with self._lock:
                self._result.errors.append(f"Timeout on {url}")
            return
        except Exception as e:
            with self._lock:
                self._result.errors.append(f"Unexpected error on {url}: {e}")
            return

        # Only parse HTML responses
        content_type = response.headers.get("Content-Type", "")
        if "text/html" not in content_type and "application/xhtml" not in content_type:
            return

        # SPA detection: detect Angular/React/Vue SPAs via framework markers OR
        # by the presence of hash-routes combined with a small initial HTML response.
        _SPA_FRAMEWORK_MARKERS = (
            "ng-version=",       # Angular: version attribute on <app-root>
            "<app-root",         # Angular: root component tag
            "ng-app",            # AngularJS: ng-app directive
            "data-ng-app",       # AngularJS: data- prefixed variant
            "__NEXT_DATA__",     # Next.js
            "window.__nuxt__",   # Nuxt.js (Vue SSR)
            "<div id=\"root\"",  # React (CRA default)
            "<div id=\"app\"",   # Vue CLI default
            "ReactDOM.render",   # React inline bootstrap
        )
        _response_text = response.text
        _is_spa = (len(_response_text.strip()) < 300 and "#" in url) or \
                  any(m in _response_text for m in _SPA_FRAMEWORK_MARKERS)
        if _is_spa:
            with self._lock:
                self._result.spa_detected = True
            self.log(f"[Crawler]   ⚡ SPA detected at {url}")

        with self._lock:
            self._result.pages_visited.append(url)

        soup = BeautifulSoup(response.text, "html.parser")

        # Extract and enqueue internal links
        if depth < self.max_depth:
            links = self._extract_links(soup, url)
            with self._lock:
                for link in links:
                    if link not in self._visited_urls:
                        self._result.internal_links.append(link)
                        # Only enqueue recursively if the redirect doesn't lead externally
                        if not self._has_external_redirect_target(link):
                            self._enqueue(link, depth + 1)

        # Extract forms
        forms = self._extract_forms(soup, url)
        with self._lock:
            for form in forms:
                key = (form.action_url, form.method)
                if key not in self._visited_forms:
                    self._visited_forms.add(key)
                    self._result.forms.append(form)

        # Extract API endpoints from inline and same-origin external scripts.
        endpoints = self._extract_api_endpoints_from_scripts(soup, url)
        with self._lock:
            for ep in endpoints:
                exists = any(e.get("method") == ep.get("method") and e.get("url") == ep.get("url") for e in self._result.api_endpoints)
                if not exists:
                    self._result.api_endpoints.append(ep)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _enqueue(self, url: str, depth: int):
        """Add a URL to the BFS queue."""
        if depth > self.max_depth:
            return
        if self._is_noise_url(url):
            return
        if url in self._visited_urls:
            return
        self._queue.append((url, depth))

    def _render_phase(self):
        """Render visited pages with Playwright to extract dynamic links/forms and capture XHR/fetch.
        
        Two-step approach per page:
        1. Passive load — capture links, forms, and XHR/fetch from initial page load
        2. Active interaction — click visible buttons/menus/icons to discover hidden
           routes and API calls (e.g. Angular dropdowns, search bars, nav menus)
        """
        if not PLAYWRIGHT_AVAILABLE:
            return

        pages_to_render = list(self._result.pages_visited)

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()

            # Copy requests session cookies into Playwright context
            playwright_cookies = []
            parsed_base = urlparse(self.base_url)
            target_domain = parsed_base.hostname or 'localhost'

            for cookie in self._session.cookies:
                playwright_cookies.append({
                    'name': cookie.name,
                    'value': cookie.value,
                    'domain': target_domain,
                    'path': cookie.path or '/',
                    'expires': cookie.expires if cookie.expires is not None else -1,
                    'httpOnly': cookie.has_nonstandard_attr('HttpOnly') or False,
                    'secure': cookie.secure or False,
                })
            if playwright_cookies:
                try:
                    context.add_cookies(playwright_cookies)
                except Exception as e:
                    self.log(f"[Crawler] Warning: Failed to load context cookies: {e}")

            for page_url in pages_to_render:
                if page_url in self._rendered_urls or len(self._rendered_urls) >= self.max_pages:
                    continue
                try:
                    page = context.new_page()

                    # Capture XHR/fetch requests to discover real API endpoints
                    captured = []
                    def on_request(req):
                        try:
                            rtype = req.resource_type
                            if rtype in ("xhr", "fetch"):
                                entry = {
                                    "method": req.method,
                                    "url": req.url,
                                    "resource_type": rtype,
                                    "post_data": req.post_data or None,
                                    "parent_url": page_url,
                                }
                                captured.append(entry)
                        except Exception:
                            pass

                    page.on("request", on_request)

                    try:
                        page.goto(page_url, timeout=self.timeout * 1000, wait_until="domcontentloaded")
                    except Exception:
                        # If DOMContentLoaded times out, just proceed with partial load
                        pass
                    # Allow JS to execute and fire XHRs
                    page.wait_for_timeout(2000)

                    # ── Step 2: Active interaction — click visible elements ────────
                    # Dismiss any overlay dialogs first (e.g. cookie banners)
                    self._dismiss_dialogs(page)

                    # Fill and submit any visible forms FIRST (before clicking
                    # around changes the page state or navigates away)
                    self._submit_rendered_forms(page, page_url, captured)

                    # Then click interactive elements to uncover hidden routes/endpoints
                    self._interact_with_page(page, page_url, captured)

                    html = page.content()
                    page.close()
                    self._rendered_urls.add(page_url)

                    soup = BeautifulSoup(html, 'html.parser')
                    
                    # Extract links from rendered HTML
                    links = self._extract_links(soup, page_url)
                    with self._lock:
                        for link in links:
                            if not self._is_noise_url(link) and link not in self._visited_urls:
                                self._result.internal_links.append(link)
                                # Re-enqueue discovered links for crawling if they don't lead externally
                                if not self._has_external_redirect_target(link):
                                    self._enqueue(link, depth=0)

                    # Extract forms from rendered HTML
                    forms = self._extract_forms(soup, page_url)
                    with self._lock:
                        for form in forms:
                            key = (form.action_url, form.method)
                            if key not in self._visited_forms:
                                self._visited_forms.add(key)
                                self._result.forms.append(form)

                    # Add captured API endpoints
                    with self._lock:
                        for c in captured:
                            key = (c.get('method'), c.get('url'))
                            exists = any(
                                e.get('method') == c.get('method') and e.get('url') == c.get('url')
                                for e in self._result.api_endpoints
                            )
                            if not exists and self._is_internal(c.get('url')) and not self._is_noise_url(c.get('url')):
                                self._result.api_endpoints.append(c)

                    # Mine rendered inline/external scripts for API endpoints too.
                    script_endpoints = self._extract_api_endpoints_from_scripts(soup, page_url)
                    with self._lock:
                        for ep in script_endpoints:
                            exists = any(
                                e.get('method') == ep.get('method') and e.get('url') == ep.get('url')
                                for e in self._result.api_endpoints
                            )
                            if not exists:
                                self._result.api_endpoints.append(ep)
                                
                except Exception as e:
                    self.log(f"[Crawler]   Render error on {page_url}: {e}")
                    continue
            
            browser.close()

    # ── Active interaction helpers ────────────────────────────────────────────

    # CSS selectors for elements that commonly hide navigation routes
    _INTERACTIVE_SELECTORS = [
        "button",                          # Standard buttons
        "[mat-button]",                    # Angular Material buttons
        "[mat-icon-button]",               # Angular Material icon buttons
        "mat-icon",                        # Material icons (often clickable)
        "[role='button']",                 # ARIA buttons
        "[role='menuitem']",               # Menu items
        ".mat-menu-trigger",              # Angular Material menu triggers
        "nav a, nav button",              # Navigation links/buttons
        "[class*='menu']",                # Generic menu elements
        "[class*='nav']",                 # Generic nav elements
        "[class*='dropdown']",            # Dropdown triggers
        "a[routerlink]",                  # Angular router links
        "a:not([href])",                  # Links without href (JS-driven)
    ]

    # Text patterns to skip (logout, destructive actions, etc.)
    _SKIP_CLICK_TEXT = (
        "logout", "log out", "sign out", "signout",
        "delete", "remove", "reset", "close",
    )

    def _dismiss_dialogs(self, page):
        """Try to dismiss common overlay dialogs (cookie banners, welcome modals)."""
        dismiss_selectors = [
            "button:has-text('Dismiss')",
            "button:has-text('Accept')",
            "button:has-text('OK')",
            "button:has-text('Got it')",
            "button:has-text('Close')",
            "a:has-text('Dismiss')",
            "[aria-label='Close Welcome Banner']",
            "[aria-label='dismiss cookie message']",
            ".close-dialog",
            ".cdk-overlay-backdrop",
        ]
        for sel in dismiss_selectors:
            try:
                el = page.locator(sel).first
                if el.is_visible(timeout=500):
                    el.click(timeout=1000)
                    page.wait_for_timeout(300)
            except Exception:
                continue

    def _interact_with_page(self, page, page_url, captured):
        """Click visible interactive elements to discover hidden routes/API calls.

        For each clickable element:
        1. Check it's visible and not a destructive action
        2. Click it
        3. Wait briefly for Angular/React to render & fire XHRs
        4. Extract any new links from the updated DOM
        5. Press Escape to close dropdowns/modals before next click
        """
        clicked = set()
        max_clicks = 20  # Safety limit

        for selector in self._INTERACTIVE_SELECTORS:
            if len(clicked) >= max_clicks:
                break
            try:
                elements = page.locator(selector).all()
            except Exception:
                continue

            for el in elements:
                if len(clicked) >= max_clicks:
                    break
                try:
                    # Skip invisible or off-screen elements
                    if not el.is_visible(timeout=300):
                        continue

                    # Get element identity to avoid clicking the same thing twice
                    try:
                        el_text = (el.text_content(timeout=500) or "").strip()[:80]
                    except Exception:
                        el_text = ""
                    try:
                        el_tag = el.evaluate("el => el.tagName + '.' + el.className")
                    except Exception:
                        el_tag = ""
                    el_key = f"{el_tag}|{el_text}"
                    if el_key in clicked:
                        continue

                    # Skip destructive actions
                    if any(skip in el_text.lower() for skip in self._SKIP_CLICK_TEXT):
                        continue

                    # Skip submit buttons — these are handled by _submit_rendered_forms
                    # which fills inputs first before clicking submit
                    try:
                        el_type = (el.get_attribute("type") or "").lower()
                        if el_type == "submit":
                            continue
                    except Exception:
                        pass

                    # Click the element
                    el.click(timeout=1000)
                    clicked.add(el_key)
                    # Wait for Angular/React to render new content and fire XHRs
                    page.wait_for_timeout(800)

                    # Extract any new links from the current DOM state
                    try:
                        new_html = page.content()
                        new_soup = BeautifulSoup(new_html, 'html.parser')
                        new_links = self._extract_links(new_soup, page_url)
                        new_forms = self._extract_forms(new_soup, page_url)

                        with self._lock:
                            for link in new_links:
                                if not self._is_noise_url(link) and link not in self._visited_urls:
                                    if link not in self._result.internal_links:
                                        self._result.internal_links.append(link)
                                    if not self._has_external_redirect_target(link):
                                        self._enqueue(link, depth=0)

                            for form in new_forms:
                                key = (form.action_url, form.method)
                                if key not in self._visited_forms:
                                    self._visited_forms.add(key)
                                    self._result.forms.append(form)
                    except Exception:
                        pass

                    # Press Escape to close any dropdown/modal before next click
                    try:
                        page.keyboard.press("Escape")
                        page.wait_for_timeout(300)
                    except Exception:
                        pass

                except Exception:
                    # Element may have become stale or detached — move on
                    continue

        if clicked:
            self.log(f"[Crawler]   Clicked {len(clicked)} interactive elements on {page_url}")

    # Test values to fill into form fields based on input type/name
    _FILL_VALUES = {
        "email":    "scanner@test.local",
        "password": "TestPass123!",
        "username": "scanner_test",
        "user":     "scanner_test",
        "name":     "Test User",
        "search":   "test",
        "q":        "test",
        "query":    "test",
        "phone":    "1234567890",
        "url":      "http://test.local",
    }

    def _guess_fill_value(self, input_type, input_name):
        """Pick a test value for a form field based on its type and name."""
        name_lower = (input_name or "").lower()
        # Check name-based matches first
        for key, val in self._FILL_VALUES.items():
            if key in name_lower:
                return val
        # Fall back to type-based defaults
        type_defaults = {
            "email": "scanner@test.local",
            "password": "TestPass123!",
            "number": "1",
            "tel": "1234567890",
            "url": "http://test.local",
        }
        return type_defaults.get(input_type, "test")

    def _submit_rendered_forms(self, page, page_url, captured):
        """Find forms on a rendered page, fill them with test values, and submit
        to capture the resulting API call.

        Uses a single JavaScript evaluation to find submit buttons, locate their
        parent form containers, and fill inputs — all in the browser context.
        Then clicks submit from Python to trigger the XHR/fetch capture.
        No hardcoded endpoints needed.
        """
        try:
            # Use JavaScript to find all submit buttons and their form containers,
            # then fill the inputs with test values — all in one browser evaluation
            form_count = page.evaluate("""() => {
                const fillValues = {
                    'email': 'scanner@test.local',
                    'password': 'TestPass123!',
                    'username': 'scanner_test',
                    'user': 'scanner_test',
                    'name': 'Test User',
                    'search': 'test',
                    'q': 'test',
                    'query': 'test',
                    'phone': '1234567890',
                    'url': 'http://test.local',
                };
                const typeDefaults = {
                    'email': 'scanner@test.local',
                    'password': 'TestPass123!',
                    'number': '1',
                    'tel': '1234567890',
                };

                function guessValue(input) {
                    let name = (input.name || input.id || input.getAttribute('aria-label') || '').toLowerCase();
                    for (let [key, val] of Object.entries(fillValues)) {
                        if (name.includes(key)) return val;
                    }
                    return typeDefaults[input.type] || 'test';
                }

                function findContainer(btn) {
                    // Check for <form> ancestor
                    let form = btn.closest('form');
                    if (form) return form;
                    // Walk up to find ancestor with >=2 inputs
                    let node = btn.parentElement;
                    for (let i = 0; i < 10 && node; i++) {
                        if (node.querySelectorAll('input, textarea').length >= 2) return node;
                        node = node.parentElement;
                    }
                    return null;
                }

                // Find all submit-like buttons
                let submitBtns = [
                    ...document.querySelectorAll('button[type="submit"]'),
                    ...document.querySelectorAll('input[type="submit"]'),
                ];
                // Also try buttons with common action text
                document.querySelectorAll('button').forEach(btn => {
                    let text = (btn.textContent || '').toLowerCase();
                    if (['log in','login','sign in','submit','register','sign up','send'].some(t => text.includes(t))) {
                        if (!submitBtns.includes(btn)) submitBtns.push(btn);
                    }
                });

                let filled = 0;
                let processedContainers = new Set();

                for (let btn of submitBtns) {
                    if (!btn.offsetParent) continue;  // not visible

                    let container = findContainer(btn);
                    if (!container) continue;

                    let containerId = container.tagName + '|' + container.id + '|' + container.className;
                    if (processedContainers.has(containerId)) continue;
                    processedContainers.add(containerId);

                    let inputs = container.querySelectorAll('input, textarea');
                    for (let inp of inputs) {
                        if (!inp.offsetParent) continue;  // not visible
                        let t = (inp.type || 'text').toLowerCase();
                        if (['hidden','submit','button','checkbox','radio','file','image','reset'].includes(t)) continue;

                        let val = guessValue(inp);
                        // Use native input setter to trigger Angular/React change detection
                        let nativeSetter = Object.getOwnPropertyDescriptor(
                            window.HTMLInputElement.prototype, 'value'
                        ).set;
                        nativeSetter.call(inp, val);
                        inp.dispatchEvent(new Event('input', {bubbles: true}));
                        inp.dispatchEvent(new Event('change', {bubbles: true}));
                        filled++;
                    }
                }
                return filled;
            }""")

            if form_count == 0:
                return

            # Small delay for Angular/React to process the input events
            page.wait_for_timeout(500)

            # Now click submit buttons from Python (to capture XHR via our listener)
            captured_before = len(captured)
            submitted = False

            for sel in ["button[type='submit']", "input[type='submit']"]:
                try:
                    btn = page.locator(sel).first
                    if btn.is_visible(timeout=500):
                        btn.click(timeout=2000)
                        submitted = True
                        break
                except Exception:
                    continue

            if submitted:
                page.wait_for_timeout(1500)
                new_captures = len(captured) - captured_before
                if new_captures > 0:
                    self.log(
                        f"[Crawler]   Form submission on {page_url} "
                        f"triggered {new_captures} API call(s)"
                    )
                self._dismiss_dialogs(page)

        except Exception:
            pass

    def _normalise(self, url: str, keep_fragment: bool = False) -> str:
        """Normalise URL for deduplication.

        By default fragments are stripped (server-side URLs). When
        `keep_fragment=True` fragments are preserved so SPA hash-routes
        like `#/login` can be tracked separately.
        """
        if not keep_fragment:
            url, _ = urldefrag(url)
        parsed = urlparse(url)
        # Remove default ports
        netloc = parsed.netloc.lower()
        if netloc.endswith(":80") and parsed.scheme == "http":
            netloc = netloc[:-3]
        if netloc.endswith(":443") and parsed.scheme == "https":
            netloc = netloc[:-4]
        if keep_fragment:
            return urlunparse(parsed._replace(netloc=netloc))
        return urlunparse(parsed._replace(netloc=netloc, fragment=""))

    def _is_internal(self, url: str) -> bool:
        """Return True only if URL is on the locked target domain."""
        try:
            host = urlparse(url).netloc.lower()
            # Strip www prefix for comparison
            host_clean    = host.removeprefix("www.")
            target_clean  = self.target_host.removeprefix("www.")
            return host_clean == target_clean or host == ""
        except Exception:
            return False

    def _has_external_redirect_target(self, url: str) -> bool:
        """
        Return True if URL is a redirect with an external domain target.
        Examples:
        - /redirect?to=https://github.com/... → True (external target)
        - /redirect?to=/internal/page → False (internal target)
        - /api/endpoint?callback=https://evil.com → True (external callback)
        """
        try:
            parsed = urlparse(url)
            params = parse_qs(parsed.query, keep_blank_values=True)
            
            # Check for redirect-like parameters
            redirect_params = {'to', 'goto', 'redirect', 'redirect_to', 'return', 'return_to', 
                             'continue', 'callback', 'url', 'link', 'target', 'destination'}
            
            for param_name in redirect_params:
                if param_name in params:
                    target_value = params[param_name][0]
                    # If target is an absolute URL with external domain, skip it
                    if target_value.startswith(('http://', 'https://')):
                        target_host = urlparse(target_value).netloc.lower()
                        target_clean = target_host.removeprefix("www.")
                        current_clean = self.target_host.removeprefix("www.")
                        if target_clean != current_clean:
                            return True
            return False
        except Exception:
            return False

    def _is_state_changing_link(self, url: str) -> bool:
        try:
            path = urlparse(url).path.lower()
            return any(hint in path for hint in STATE_CHANGING_PATH_HINTS)
        except Exception:
            return False

    def _is_noise_url(self, url: str) -> bool:
        try:
            lowered = (url or "").lower()
            parsed = urlparse(lowered)
            return (
                any(marker in lowered for marker in NOISE_URL_MARKERS)
                or parsed.path.endswith(STATIC_SUFFIXES)
            )
        except Exception:
            return True

    def _is_fetchable_script_url(self, url: str) -> bool:
        try:
            lowered = (url or "").lower()
            parsed = urlparse(lowered)
            if any(marker in lowered for marker in ("socket.io", "sockjs", "websocket", "/ws/")):
                return False
            return parsed.path.endswith((".js", ".mjs"))
        except Exception:
            return False

    def _extract_links(self, soup: BeautifulSoup, page_url: str) -> list[str]:
        """
        Extract all internal links from a page using multiple strategies:
        1. <a href="..."> tags
        2. Inline onclick handlers
        3. data-* attributes
        4. Client-side routes in JavaScript
        5. Common URL patterns in text (URLs, paths, endpoints)
        """
        links = []
        seen = set()

        # Strategy 1: Extract <a href> links
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if not href or href.startswith(("mailto:", "tel:", "javascript:")):
                continue

            # Handle SPA hash-routes like "#/login" — preserve fragment
            keep_fragment = href.startswith("#")
            absolute = urljoin(page_url, href)
            normalised = self._normalise(absolute, keep_fragment=keep_fragment)

            if not self._is_internal(normalised):
                continue
            if self._is_noise_url(normalised):
                continue
            if self._is_state_changing_link(normalised):
                continue
            
            # Keep redirects with external targets for scanning, but don't follow them recursively
            # (Filtering is performed at enqueuing stage)
            pass
            
            if normalised not in seen:
                seen.add(normalised)
                links.append(normalised)

        # Strategy 2: Extract links from onclick handlers
        for tag in soup.find_all():
            onclick = tag.get("onclick", "")
            if onclick:
                urls = self._extract_urls_from_string(onclick)
                for url in urls:
                    absolute = urljoin(page_url, url)
                    normalised = self._normalise(absolute)
                    if (
                        self._is_internal(normalised)
                        and not self._is_noise_url(normalised)
                        and not self._is_state_changing_link(normalised)
                        and normalised not in seen
                    ):
                        seen.add(normalised)
                        links.append(normalised)

        # Strategy 3: Extract from data-* attributes
        for tag in soup.find_all():
            for attr in tag.attrs:
                if attr.startswith("data-"):
                    val = tag.get(attr, "")
                    if isinstance(val, str):
                        urls = self._extract_urls_from_string(val)
                        for url in urls:
                            absolute = urljoin(page_url, url)
                            normalised = self._normalise(absolute)
                            if (
                                self._is_internal(normalised)
                                and not self._is_noise_url(normalised)
                                and not self._is_state_changing_link(normalised)
                                and normalised not in seen
                            ):
                                seen.add(normalised)
                                links.append(normalised)

        # Strategy 4: Extract client-side routes from inline scripts (SPA detection)
        routes = self._extract_routes_from_scripts(soup, page_url)
        for r in routes:
            if self._is_noise_url(r):
                continue
            if self._is_state_changing_link(r):
                continue
            if r not in seen and self._is_internal(r):
                seen.add(r)
                links.append(r)

        return links

    def _extract_urls_from_string(self, text: str) -> list[str]:
        """
        Extract URLs and paths from a string (onclick, data-*, script content, etc.)
        Patterns:
        - Absolute URLs: http(s)://...
        - Root-relative paths: /path/to/page
        - Relative paths: ./path or ../path
        """
        urls = []
        
        # Match http(s) URLs
        for m in re.finditer(r'https?://[^\s"\'<>]+', text, re.IGNORECASE):
            urls.append(m.group(0).rstrip('},);\'"`'))
        
        # Match root-relative paths: /path/to/resource (avoid binary/asset patterns)
        for m in re.finditer(r'(?:["\'`])(/[A-Za-z0-9_\-/.#]+)(?:["\'`])', text):
            path = m.group(1)
            # Skip asset paths
            if not any(path.startswith(p) for p in ("/static", "/assets", "/images", "/img", "/css", "/js", "/fonts")):
                urls.append(path)
        
        return urls

    def _extract_routes_from_scripts(self, soup: BeautifulSoup, page_url: str) -> list[str]:
        """
        Heuristic: scan inline <script> text for client-side routes and API endpoints.
        Patterns:
        - Hash routes: "#/login", "#/profile/123"
        - REST endpoints: "/api/users", "/rest/products"
        - Route definitions: "'path': '/user'" or "path: '/dashboard'"
        """
        import re

        routes = set()
        base = page_url.split('#', 1)[0]

        for script in soup.find_all("script"):
            if not script.string:
                continue
            text = script.string

            # Pattern 1: Hash routes like #/login, #/profile/123
            for m in re.finditer(r'#(/[A-Za-z0-9_\-/.?=&]*)', text):
                route = m.group(1)
                if route and len(route) > 1:  # Avoid single "/#"
                    url = base + "#" + route
                    routes.add(self._normalise(url, keep_fragment=True))

            # Pattern 2: REST/API endpoints like /api/*, /rest/*, /graphql
            for m in re.finditer(r'["\']?(/(?:api|rest|graphql|v\d+)[^\s"\']*)', text):
                path = m.group(1)
                if path and path not in ("/static", "/assets") and len(path) > 4:
                    url = urljoin(base, path)
                    routes.add(self._normalise(url))

            # Pattern 3: Route table definitions and path patterns
            for m in re.finditer(r'["\']?(?:path|route|url|href)["\']?\s*[=:]\s*["\'](/[A-Za-z0-9_\-/.?=&#]*)["\']', text):
                path = m.group(1)
                if path and len(path) > 1:
                    url = urljoin(base, path)
                    routes.add(self._normalise(url, keep_fragment="#" in path))

            # Pattern 4: Catch common SPA routes in longer strings
            for m in re.finditer(r'["\'/]+(/?(?:admin|login|signup|register|profile|dashboard|user|product|order|cart|home|page)[A-Za-z0-9_\-/]*)["\']', text, re.IGNORECASE):
                path = m.group(1)
                if not path.startswith("//"):  # Avoid protocol-relative URLs
                    if path.startswith("/"):
                        url = urljoin(base, path)
                        routes.add(self._normalise(url))
                    else:
                        url = base + "#/" + path.lstrip("/")
                        routes.add(self._normalise(url, keep_fragment=True))

        return list(routes)

    def _script_texts(self, soup: BeautifulSoup, page_url: str) -> list[str]:
        texts = []
        for script in soup.find_all("script"):
            if script.string:
                texts.append(script.string)
                continue

            src = script.get("src")
            if not src:
                continue
            script_url = self._normalise(urljoin(page_url, src))
            if not self._is_internal(script_url) or not self._is_fetchable_script_url(script_url):
                continue
            try:
                r = self._session.get(script_url, timeout=self.timeout, verify=False)
                if r.status_code < 400:
                    texts.append((r.text or "")[:1_000_000])
            except Exception:
                continue
        return texts

    def _extract_api_endpoints_from_scripts(self, soup: BeautifulSoup, page_url: str) -> list[dict]:
        endpoints = []
        seen = set()
        base = page_url.split("#", 1)[0]

        for text in self._script_texts(soup, page_url):
            patterns = [
                r'["\'`](/(?:api|rest|graphql|v\d+)[A-Za-z0-9_\-/.?=&:%]*)["\'`]',
                r'["\'`]((?:api|rest|graphql|v\d+)/[A-Za-z0-9_\-/.?=&:%]*)["\'`]',
            ]
            for pattern in patterns:
                for match in re.finditer(pattern, text):
                    path = match.group(1)
                    if not path.startswith("/"):
                        path = "/" + path
                    url = self._normalise(urljoin(base, path))
                    if self._is_noise_url(url) or not self._is_internal(url):
                        continue
                    key = ("UNKNOWN", url)
                    if key in seen:
                        continue
                    seen.add(key)
                    endpoints.append({
                        "method": "UNKNOWN",
                        "url": url,
                        "resource_type": "script",
                        "post_data": None,
                        "parent_url": page_url,
                    })

        return endpoints

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> list[FormData]:
        """
        Deep-extract all <form> elements.
        Returns FormData objects with action URL, method, and full input list.
        Input names are what SQLi/XSS modules need to inject payloads.
        """
        forms = []
        for form_tag in soup.find_all("form"):
            # Resolve action URL
            raw_action = form_tag.get("action", "")
            action_url = urljoin(page_url, raw_action) if raw_action else page_url
            action_url = self._normalise(action_url)

            # Drop external form actions
            if not self._is_internal(action_url):
                continue

            method = form_tag.get("method", "get").upper()
            if method not in ("GET", "POST"):
                method = "POST"

            # Extract all input fields (input, textarea, select)
            raw_inputs = []
            for tag in form_tag.find_all(["input", "textarea", "select"]):
                name = tag.get("name", "").strip()
                if not name:
                    continue
                raw_inputs.append({
                    "name":  name,
                    "type":  tag.get("type", "text").lower(),
                    "value": tag.get("value", ""),
                })

            # Skip forms with no injectable fields
            injectable = [
                i for i in raw_inputs
                if i["type"] not in ("submit", "button", "image", "reset", "hidden", "file")
            ]
            if not injectable:
                continue

            forms.append(FormData(
                page_url=page_url,
                action_url=action_url,
                method=method,
                inputs=[i["name"] for i in injectable],
                raw_inputs=raw_inputs,
            ))
        return forms


# ── CLI entry point ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys, json

    if len(sys.argv) < 2:
        print("Usage: python3 crawler.py <url> [max_depth] [max_pages]")
        sys.exit(1)

    url        = sys.argv[1]
    max_depth  = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    max_pages  = int(sys.argv[3]) if len(sys.argv) > 3 else 100

    crawler = Crawler(url, max_depth=max_depth, max_pages=max_pages, log_fn=print)
    result  = crawler.run()

    print("\n── Crawl Summary ────────────────────────────────────────────")
    print(f"Pages visited   : {len(result.pages_visited)}")
    print(f"Forms found     : {len(result.forms)}")
    print(f"Internal links  : {len(result.internal_links)}")
    print(f"API endpoints   : {len(result.api_endpoints)}")
    print(f"SPA detected    : {result.spa_detected}")
    print(f"Errors          : {len(result.errors)}")

    if result.pages_visited:
        print("\n── Pages Visited ────────────────────────────────────────────")
        for p in result.pages_visited[:20]:
            print(f"  {p}")
        if len(result.pages_visited) > 20:
            print(f"  ... and {len(result.pages_visited) - 20} more")

    if result.internal_links:
        print("\n── Discovered Links ────────────────────────────────────────")
        for link in sorted(set(result.internal_links))[:30]:
            print(f"  {link}")
        if len(set(result.internal_links)) > 30:
            print(f"  ... and {len(set(result.internal_links)) - 30} more")

    if result.forms:
        print("\n── Forms (ready for SQLi/XSS injection) ─────────────────────")
        for f in result.forms[:10]:
            print(f"  [{f.method}] {f.action_url}")
            print(f"    Fields: {', '.join(f.inputs)}")
        if len(result.forms) > 10:
            print(f"  ... and {len(result.forms) - 10} more forms")

    if result.api_endpoints:
        print("\n── API Endpoints (captured via XHR/fetch) ────────────────────")
        for ep in result.api_endpoints[:10]:
            print(f"  [{ep['method']}] {ep['url']}")
        if len(result.api_endpoints) > 10:
            print(f"  ... and {len(result.api_endpoints) - 10} more")

    if result.errors:
        print("\n── Errors ────────────────────────────────────────────────────")
        for e in result.errors[:10]:
            print(f"  {e}")
