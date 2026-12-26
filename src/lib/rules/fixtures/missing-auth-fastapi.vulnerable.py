from fastapi import APIRouter

router = APIRouter()


@router.post("/items")
async def create_item(name: str):
    return {"created": name}
