import uuid
import logging
from fastapi import FastAPI, HTTPException

app = FastAPI()
logger = logging.getLogger("fastapi")

# Safe 1: Server-side logging with generic detail and error ID
@app.get("/items/{item_id}")
async def read_item(item_id: str):
    error_id = str(uuid.uuid4())
    try:
        raise KeyError("Item lookup error")
    except Exception as e:
        logger.exception("Failed to read item", extra={"error_id": error_id})
        raise HTTPException(
            status_code=500,
            detail=f"An unexpected error occurred. Reference ID: {error_id}"
        )

# Safe 2: Generic error response without raw exception exposure
@app.post("/items")
async def create_item():
    error_id = str(uuid.uuid4())
    try:
        raise RuntimeError("DB connection pool exhausted")
    except Exception as e:
        logger.error("Failed to create item", exc_info=True, extra={"error_id": error_id})
        raise HTTPException(
            status_code=500,
            detail="Item creation could not be completed"
        )
