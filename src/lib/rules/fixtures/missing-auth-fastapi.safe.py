from fastapi import APIRouter, Depends

router = APIRouter()


def get_current_user():
    return {"id": "user-1"}


@router.post("/items")
async def create_item(name: str, user=Depends(get_current_user)):
    return {"created": name, "owner": user["id"]}
