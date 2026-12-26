from fastapi import FastAPI, WebSocket

app = FastAPI()


@app.websocket("/ws/notifications")
async def notifications_ws(websocket: WebSocket):
    await websocket.accept()
    await websocket.send_text("connected")
