from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

# Vulnerable 1: CORSMiddleware with wildcard origins and credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Vulnerable 2: Cookie set without security attributes
@app.post("/login")
def login(response: Response):
    response.set_cookie(key="session_token", value="super_secret")
    return {"status": "ok"}
