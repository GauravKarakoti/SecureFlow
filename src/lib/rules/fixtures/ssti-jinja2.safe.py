from flask import Flask, request
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)
sandbox_env = SandboxedEnvironment(autoescape=True)


@app.get("/greet")
def greet():
    name = request.args.get("name", "guest")
    template = sandbox_env.from_string("<h1>Hello {{ name }}</h1>")
    return template.render(name=name)
