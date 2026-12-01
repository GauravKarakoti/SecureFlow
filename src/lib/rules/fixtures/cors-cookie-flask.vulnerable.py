from flask import Flask, request, make_response
from flask_cors import CORS

app = Flask(__name__)

# Vulnerable 1: Wildcard CORS with credentials
CORS(app, origins="*", supports_credentials=True)

# Vulnerable 2: Origin reflection without allowlist
@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response

# Vulnerable 3: Cookie set without security flags
@app.route("/login", methods=["POST"])
def login():
    resp = make_response({"status": "ok"})
    resp.set_cookie("auth_token", "secret123")
    return resp

# Vulnerable 4: Insecure session cookie settings
app.config["SESSION_COOKIE_HTTPONLY"] = False
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_SAMESITE"] = None
