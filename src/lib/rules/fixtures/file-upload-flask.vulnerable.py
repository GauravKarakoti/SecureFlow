import os
from flask import Flask, request

app = Flask(__name__)
UPLOAD_DIR = "/var/www/static/uploads"


@app.post("/upload")
def upload_file():
    uploaded = request.files["file"]
    uploaded.save(os.path.join(UPLOAD_DIR, uploaded.filename))
    return {"ok": True}
