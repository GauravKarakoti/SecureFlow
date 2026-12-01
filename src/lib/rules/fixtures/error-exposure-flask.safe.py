import uuid
import logging
import os
from flask import Flask, jsonify, request

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Safe 1: Server-side traceback logging with opaque error ID return
@app.route("/api/data", methods=["GET"])
def get_data():
    error_id = str(uuid.uuid4())
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        logger.exception("Data lookup failed", extra={"error_id": error_id})
        return jsonify({
            "message": "Internal Server Error",
            "error_id": error_id
        }), 500

# Safe 2: Server-side logging without returning str(e)
@app.route("/api/process", methods=["POST"])
def process_data():
    error_id = str(uuid.uuid4())
    try:
        raise RuntimeError("Internal crypto engine faulted")
    except Exception as e:
        logger.error("Processing failed: %s", e, extra={"error_id": error_id})
        return jsonify({
            "error": "Failed to process request",
            "error_id": error_id
        }), 500

# Safe 3: Debug mode configured from environment variable defaulting to False
DEBUG = os.getenv("FLASK_DEBUG", "false").lower() == "true"

if __name__ == "__main__":
    app.run(debug=DEBUG, port=5000)
