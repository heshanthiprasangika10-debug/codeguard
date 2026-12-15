# INTENTIONALLY VULNERABLE demo file used by CodeGuard tests. Do NOT use this code.
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess as sp

import requests
import yaml
from flask import Flask, render_template_string, request

app = Flask(__name__)
DB_PASSWORD = "SuperSecret#2024"


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return sp.check_output("nslookup " + host, shell=True)


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr")))


@app.route("/hello")
def hello():
    return render_template_string("<h1>Hello " + request.args.get("name") + "</h1>")


@app.route("/load")
def load():
    data = pickle.loads(request.data)
    cfg = yaml.load(request.data)
    return str(data) + str(cfg)


@app.route("/file")
def read_file():
    with open("uploads/" + request.args.get("name")) as fh:
        return fh.read()


def fetch():
    return requests.get("https://internal.example.local/api", verify=False)


def hash_password(pw):
    return hashlib.md5(pw.encode()).hexdigest()


reset_token = str(random.randint(100000, 999999))

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
