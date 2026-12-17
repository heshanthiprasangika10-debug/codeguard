"""Intentionally vulnerable demo: user input reaches dangerous functions THROUGH VARIABLES."""
import os
import sqlite3
import subprocess

import requests
from flask import Flask, redirect, request

app = Flask(__name__)
db = sqlite3.connect("app.db")


@app.route("/user")
def get_user():
    uid = request.args["id"]
    query = "SELECT * FROM users WHERE id = " + uid
    return str(db.execute(query).fetchall())


@app.route("/ping/<host>")
def ping(host):
    cmd = f"ping -c 1 {host}"
    os.system(cmd)
    return "ok"


@app.route("/fetch")
def fetch():
    target = request.args.get("url")
    return requests.get(target).text


@app.route("/go")
def go():
    nxt = request.args.get("next")
    return redirect(nxt)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    return f"<h1>Hello {name}</h1>"
