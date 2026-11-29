from flask import Flask, request, make_response
from flask_cors import CORS

app = Flask(__name__)

ALLOWED_ORIGINS = ["https://app.example.com", "https://api.example.com"]

# Safe 1: Explicit origin allowlist with credentials
CORS(app, origins=ALLOWED_ORIGINS, supports_credentials=True)

# Safe 2: Validated origin reflection
@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin and origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

# Safe 3: Cookie configured with all security parameters
@app.route("/login", methods=["POST"])
def login():
    resp = make_response({"status": "ok"})
    resp.set_cookie("auth_token", "secret123", httponly=True, secure=True, samesite="Strict")
    return resp

# Safe 4: Secure session configuration settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
