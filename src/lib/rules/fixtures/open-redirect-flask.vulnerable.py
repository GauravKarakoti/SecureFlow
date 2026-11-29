from flask import Flask, request, redirect
import flask

app = Flask(__name__)

# Vulnerable 1: Direct request.args.get in redirect
@app.route("/login")
def login():
    return redirect(request.args.get("next"))

# Vulnerable 2: Intermediate target variable from request.args without validation
@app.route("/auth")
def auth():
    target = request.args.get("redirect")
    return redirect(target)

# Vulnerable 3: Form field redirect with flask.redirect
@app.route("/switch", methods=["POST"])
def switch():
    url = request.form.get("returnUrl")
    return flask.redirect(url)
