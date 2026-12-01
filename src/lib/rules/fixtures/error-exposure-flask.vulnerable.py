import traceback
import uuid
import logging
from flask import Flask, jsonify, request, Response

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Vulnerable 1: Exposing traceback.format_exc() in HTTP response
@app.route("/api/data", methods=["GET"])
def get_data():
    try:
        raise ValueError("Invalid internal state requested")
    except Exception:
        return jsonify({"trace": traceback.format_exc()}), 500

# Vulnerable 2: Returning str(e) exception message directly to client
@app.route("/api/process", methods=["POST"])
def process_data():
    try:
        raise RuntimeError("Internal crypto engine faulted")
    except Exception as e:
        return jsonify(error=str(e)), 500

# Vulnerable 3: Hardcoded DEBUG = True in app config
app.config["DEBUG"] = True

# Vulnerable 4: app.run(debug=True)
if __name__ == "__main__":
    app.run(debug=True, port=5000)
