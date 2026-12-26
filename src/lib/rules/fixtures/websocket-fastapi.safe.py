from fastapi import FastAPI, Query, WebSocket, status

app = FastAPI()
ALLOWED_ORIGINS = {"https://app.example.com"}


def verify_session_token(token: str) -> bool:
    return bool(token)


@app.websocket("/ws/notifications")
async def notifications_ws(websocket: WebSocket, token: str = Query(...)):
    origin = websocket.headers.get("origin")
    if origin not in ALLOWED_ORIGINS or not verify_session_token(token):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept()
