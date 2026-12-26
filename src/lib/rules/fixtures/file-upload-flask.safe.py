import os
import uuid
import magic
from flask import Flask, abort, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
UPLOAD_DIR = "/var/app/private-uploads"
ALLOWED_EXTENSIONS = {".png", ".jpg"}


@app.post("/upload")
def upload_file():
    uploaded = request.files["file"]
    safe_orig = secure_filename(uploaded.filename or "")
    ext = os.path.splitext(safe_orig)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        abort(400)
    header = uploaded.stream.read(2048)
    uploaded.stream.seek(0)
    if magic.from_buffer(header, mime=True) not in {"image/png", "image/jpeg"}:
        abort(400)
    generated_name = f"{uuid.uuid4().hex}{ext}"
    uploaded.save(os.path.join(UPLOAD_DIR, generated_name))
    return {"stored_as": generated_name}
