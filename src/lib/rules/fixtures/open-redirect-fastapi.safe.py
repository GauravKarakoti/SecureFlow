from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

app = FastAPI()

ALLOWED_DOMAINS = {"example.com", "api.example.com"}

# Safe 1: Constant literal redirect
@app.get("/home")
def home():
    return RedirectResponse(url="/docs")

# Safe 2: Validated relative path
@app.get("/login")
def login(next: str):
    if next.startswith("/") and not next.startswith("//"):
        return RedirectResponse(url=next)
    return RedirectResponse(url="/dashboard")

# Safe 3: Validated against ALLOWED_DOMAINS
@app.get("/oauth/callback")
def oauth_callback(return_url: str):
    if return_url in ALLOWED_DOMAINS:
        return RedirectResponse(url=return_url)
    return RedirectResponse(url="/home")
