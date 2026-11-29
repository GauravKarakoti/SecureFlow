# Django settings with vulnerable CORS and cookie configurations

# Vulnerable 1: Wildcard CORS with credentials
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# Vulnerable 2: Session and CSRF cookie flags disabled
SESSION_COOKIE_HTTPONLY = False
SESSION_COOKIE_SECURE = False
SESSION_COOKIE_SAMESITE = None
CSRF_COOKIE_SECURE = False

# Vulnerable 3: Setting raw cookie without flags in view
def login_view(request):
    from django.http import HttpResponse
    response = HttpResponse("Logged in")
    response.set_cookie("auth_token", "abc123token")
    return response
