from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/hello")
def hello():
    return "hi"


@app.route("/account")
@login_required
def account():
    return "mine"
