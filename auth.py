"""
Authentication helper module for handling login to vulnerable applications.
"""
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse


def extract_token_from_form(html_text, token_name='user_token'):
    """Extract CSRF token or similar hidden token from form."""
    soup = BeautifulSoup(html_text, 'html.parser')
    token_input = soup.find('input', {'name': token_name})
    if token_input:
        return token_input.get('value', '')
    return ''


def detect_login_required(response_text):
    """Check if page content indicates login is required."""
    indicators = [
        'login',
        'authenticate',
        'unauthorized',
        'forbidden',
        'session expired',
        'log in'
    ]
    lower_text = response_text.lower()
    title = lower_text.count('<title>') > 0
    
    for indicator in indicators:
        if indicator in lower_text:
            return True
    return False


def authenticate_dvwa(base_url, username='admin', password='password'):
    """
    Authenticate to DVWA application.
    Returns authenticated session if successful, None otherwise.
    """
    session = requests.Session()
    
    # Extract base domain (e.g., http://localhost:8080)
    parsed = urlparse(base_url)
    domain = f"{parsed.scheme}://{parsed.netloc}"
    login_url = urljoin(domain, '/login.php')
    
    try:
        # Step 1: Get login page to extract user_token
        r = session.get(login_url, timeout=5)
        user_token = extract_token_from_form(r.text, 'user_token')
        
        # Step 2: Post login credentials
        login_data = {
            'username': username,
            'password': password,
            'user_token': user_token,
            'Login': 'Login'
        }
        
        r = session.post(login_url, data=login_data, allow_redirects=True, timeout=5)
        session.cookies.set('security', 'low', domain=parsed.hostname)
        
        # Step 3: Verify login was successful by checking if we get redirected back to login
        if 'login' not in r.text.lower() or 'sql injection' in r.text.lower():
            return session
        
        return None
        
    except Exception as e:
        print(f"[AUTH] Error during DVWA authentication: {e}")
        return None


def get_authenticated_session(url):
    """
    Automatically detect and handle authentication if needed.
    Returns a session (authenticated if required, or regular session otherwise).
    """
    session = requests.Session()
    
    try:
        r = session.get(url, timeout=5)

        # If the page looks like it requires login (login text, known login form
        # fields, or generic indicators), try DVWA authentication which uses the
        # default credentials (admin/password) or can be extended later to use
        # provided credentials.
        page_text = (r.text or '').lower()
        looks_like_login = False
        # Heuristics: explicit login text or common form fields
        if 'login' in page_text or 'authenticate' in page_text:
            looks_like_login = True
        if 'name="username"' in page_text or 'name=\'username\'' in page_text:
            looks_like_login = True
        if detect_login_required(page_text):
            looks_like_login = True

        if looks_like_login:
            auth_session = authenticate_dvwa(url)
            if auth_session:
                return auth_session
        
        return session
        
    except Exception as e:
        print(f"[AUTH] Error checking authentication requirement: {e}")
        return session
