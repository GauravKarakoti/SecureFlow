import os
import tarfile
import zipfile
from flask import request, send_file

UPLOAD_DIR = "/var/app/uploads"
DEFAULT_CONFIG_PATH = "/etc/app/config.json"


def read_constant_config():
    with open(DEFAULT_CONFIG_PATH, "r") as fh:
        return fh.read()


def read_validated_user_file():
    base_dir = os.path.realpath(UPLOAD_DIR)
    requested = request.args.get("file", "")
    resolved = os.path.realpath(os.path.join(base_dir, requested))
    if os.path.commonpath([base_dir, resolved]) != base_dir:
        raise ValueError("Invalid file path")
    with open(resolved, "r") as fh:
        return fh.read()


def serve_basename_file():
    safe_name = os.path.basename(request.args.get("name", ""))
    return send_file(os.path.join(UPLOAD_DIR, safe_name))


def extract_tar_with_pep706_filter(upload_path: str, dest_dir: str):
    with tarfile.open(upload_path, "r:*") as tf:
        tf.extractall(dest_dir, filter="data")


def extract_zip_safely(upload_path: str, dest_dir: str):
    base_real = os.path.realpath(dest_dir)
    with zipfile.ZipFile(upload_path, "r") as zf:
        for member in zf.namelist():
            member_real = os.path.realpath(os.path.join(base_real, member))
            if not member_real.startswith(base_real + os.sep):
                raise ValueError("Zip slip blocked")
        zf.extractall(dest_dir)


def extract_constant_fixture_zip(dest_dir: str):
    with zipfile.ZipFile("fixtures/sample.zip", "r") as zf:
        zf.extractall(dest_dir)
