from flask import Flask, request, jsonify
from urllib.parse import urlparse
import ipaddress
import requests
import httpx

app = Flask(__name__)

ALLOWED_HOSTS = {"api.example.com", "hooks.slack.com"}

def is_safe_host(url):
    hostname = urlparse(url).hostname
    if not hostname or hostname not in ALLOWED_HOSTS:
        return False
    return True

# Safe 1: Constant literal URL
@app.route("/sync")
def sync():
    resp = requests.get("https://api.example.com/v1/sync")
    return resp.json()

# Safe 2: Fixed base domain with f-string path parameter
@app.route("/items/<item_id>")
def get_item(item_id):
    resp = requests.get(f"https://api.example.com/items/{item_id}")
    return resp.json()

# Safe 3: Validated against allowlist
@app.route("/webhook", methods=["POST"])
def webhook():
    target_url = request.json.get("webhook_url")
    if target_url and is_safe_host(target_url):
        resp = requests.post(target_url, json={"event": "ping"})
        return jsonify({"status": resp.status_code})
    return jsonify({"error": "Host not allowed"}), 400

# Safe 4: Validated against private IP ranges
@app.route("/fetch")
def fetch_url():
    url = request.args.get("url")
    if url and not ipaddress.ip_address(urlparse(url).hostname).is_private:
        resp = httpx.get(url)
        return resp.text
    return "Blocked", 403
