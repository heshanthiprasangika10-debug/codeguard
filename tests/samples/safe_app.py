# Secure version - CodeGuard should report NO findings for this file.
import hashlib
import os
import secrets
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, render_template, request

app = Flask(__name__)
DB_PASSWORD = os.getenv("DB_PASSWORD")


@app.route("/user")
def get_user():
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (request.args.get("id"),))
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout


@app.route("/hello")
def hello():
    return render_template("hello.html", name=request.args.get("name"))


def load_config(text):
    return yaml.safe_load(text)


def fetch():
    return requests.get("https://api.example.com", timeout=10)


def checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


reset_token = secrets.token_urlsafe(32)

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
