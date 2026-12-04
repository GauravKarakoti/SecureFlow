from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

ALLOWED_ORIGINS = ["https://app.example.com", "https://api.example.com"]

# Safe 1: CORSMiddleware with explicit origin allowlist
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Safe 2: Cookie set with httponly, secure, and samesite
@app.post("/login")
def login(response: Response):
    response.set_cookie(
        key="session_token",
        value="super_secret",
        httponly=True,
        secure=True,
        samesite="lax",
    )
    return {"status": "ok"}
