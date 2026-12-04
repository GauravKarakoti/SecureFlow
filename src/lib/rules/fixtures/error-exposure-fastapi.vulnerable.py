import uuid
import logging
from fastapi import FastAPI, HTTPException
import traceback

app = FastAPI()
logger = logging.getLogger("fastapi")

# Vulnerable 1: HTTPException detail contains traceback.format_exc()
@app.get("/items/{item_id}")
async def read_item(item_id: str):
    try:
        raise KeyError("Item lookup error")
    except Exception:
        raise HTTPException(status_code=500, detail=traceback.format_exc())

# Vulnerable 2: HTTPException detail contains raw str(e)
@app.post("/items")
async def create_item():
    try:
        raise RuntimeError("DB connection pool exhausted")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
