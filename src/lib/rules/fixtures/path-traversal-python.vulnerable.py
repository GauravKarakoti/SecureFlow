import os
import tarfile
import zipfile
from pathlib import Path
from flask import request, send_file

UPLOAD_DIR = "/var/app/uploads"


def read_user_file():
    filename = request.args.get("file", "")
    return open(os.path.join(UPLOAD_DIR, filename), "r").read()


def download_report(filename: str):
    report_path = os.path.join(UPLOAD_DIR, filename)
    return send_file(report_path)


def read_doc_via_pathlib():
    doc = request.args.get("doc", "")
    return Path(doc).read_text()


def extract_uploaded_zip(upload_path: str, dest_dir: str):
    with zipfile.ZipFile(upload_path, "r") as zf:
        zf.extractall(dest_dir)


def extract_uploaded_tar(upload_path: str, dest_dir: str):
    with tarfile.open(upload_path, "r:*") as tf:
        tf.extractall(dest_dir)
