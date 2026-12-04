# Django settings with secure CORS and cookie configurations

# Safe 1: Explicit origin allowlist with credentials
CORS_ALLOWED_ORIGINS = [
    "https://app.example.com",
    "https://admin.example.com",
]
CORS_ALLOW_CREDENTIALS = True

# Safe 2: Session and CSRF cookies properly secured
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = True

# Safe 3: Setting cookie with all security flags in view
def login_view(request):
    from django.http import HttpResponse
    response = HttpResponse("Logged in")
    response.set_cookie("auth_token", "abc123token", httponly=True, secure=True, samesite="Lax")
    return response
