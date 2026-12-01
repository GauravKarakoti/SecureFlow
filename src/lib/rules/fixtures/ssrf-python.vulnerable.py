from flask import Flask, request, jsonify
import requests
import httpx
import urllib.request

app = Flask(__name__)

# Vulnerable 1: Direct request.args.get in requests.get
@app.route("/preview")
def preview():
    resp = requests.get(request.args.get("url"))
    return resp.text

# Vulnerable 2: Intermediate target_url from request.json without validation
@app.route("/webhook", methods=["POST"])
def webhook():
    data = request.json or {}
    target_url = data.get("webhook_url")
    resp = requests.post(target_url, json={"status": "delivered"})
    return jsonify({"code": resp.status_code})

# Vulnerable 3: httpx.get with image_url from request query
@app.route("/image-proxy")
def image_proxy():
    image_url = request.args.get("image_url")
    client = httpx.Client()
    response = client.get(image_url)
    return response.content

# Vulnerable 4: urllib.request.urlopen with remote URL
def fetch_feed(request):
    feed_url = request.args.get("feed")
    return urllib.request.urlopen(feed_url).read()
