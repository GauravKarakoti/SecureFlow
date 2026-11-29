from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

app = FastAPI()

# Vulnerable 1: Route parameter 'next' passed to RedirectResponse url keyword argument
@app.get("/login")
def login(next: str):
    return RedirectResponse(url=next)

# Vulnerable 2: request.query_params.get passed to RedirectResponse
@app.get("/auth")
def auth(request: Request):
    target = request.query_params.get("redirect")
    return RedirectResponse(target)

# Vulnerable 3: Route parameter 'return_url' without validation
@app.get("/oauth/callback")
def oauth_callback(return_url: str):
    return RedirectResponse(return_url)
