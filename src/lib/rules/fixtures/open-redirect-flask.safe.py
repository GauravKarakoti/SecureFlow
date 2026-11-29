from flask import Flask, request, redirect
from urllib.parse import urlparse

app = Flask(__name__)

ALLOWED_HOSTS = {"example.com", "dashboard.example.com"}

def is_safe_url(target):
    ref_url = urlparse(request.host_url)
    test_url = urlparse(target)
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc

# Safe 1: Constant literal redirect
@app.route("/default")
def default():
    return redirect("/dashboard")

# Safe 2: Validated with is_safe_url helper
@app.route("/login")
def login():
    next_url = request.args.get("next")
    if next_url and is_safe_url(next_url):
        return redirect(next_url)
    return redirect("/home")

# Safe 3: Validated relative path
@app.route("/auth")
def auth():
    target = request.args.get("redirect")
    if target and target.startswith("/") and not target.startswith("//"):
        return redirect(target)
    return redirect("/welcome")

# Safe 4: Validated against ALLOWED_HOSTS
@app.route("/portal")
def portal():
    url = request.args.get("returnUrl")
    if url and urlparse(url).netloc in ALLOWED_HOSTS:
        return redirect(url)
    return redirect("/portal/home")
