import sqlite3
import os
import hashlib
import hmac
import json
import base64
import requests
import sys
from flask import Flask, request, jsonify

app = Flask(__name__)
db_name = "logs.db"
sql_file = "logs.sql"
key_file = "key.txt"
db_flag = False

with open(key_file, 'r') as f:
    secret_key = f.read()

def create_db():
    conn = sqlite3.connect(db_name)
    with open(sql_file, 'r') as sql_startup:
        init_db = sql_startup.read()
    cursor = conn.cursor()
    cursor.executescript(init_db)
    conn.commit()
    conn.close()
    global db_flag
    db_flag = True
    return conn

def get_db():
    if not db_flag:
        create_db()
    conn = sqlite3.connect(db_name)
    return conn

def verify_jwt(token):
    global secret_key
    try:
        header_b64, payload_b64, signature = token.split(".")
        expected_signature = hmac.new(secret_key.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_signature, signature):
            return {"username": "NULL"}
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "==").decode("utf-8"))
        return payload
    except Exception:
        return {"username": "NULL"}

def is_employee(username):
    try:
        r = requests.get(url="http://user:5000/is_employee", headers={"Authorization": username})
        data = r.json()["is_employee"]
        return data == 1
    except Exception:
        return False

@app.route('/', methods=['GET'])
def index():
    return "Server is running"

@app.route('/view_log', methods=['GET'])
def view_log():
    token = request.headers.get("Authorization")
    data = verify_jwt(token)
    requester = data.get("username")
    if requester == "NULL":
        return jsonify({"status": 2, "data": "NULL"})
    args = request.args
    username = args.get('username')
    product = args.get('product')
    conn = get_db()
    cursor = conn.cursor()
    try:
        if username:
            if username != requester and not is_employee(requester):
                return jsonify({"status": 3, "data": "NULL"})
            cursor.execute("SELECT event, username, name FROM logs WHERE username = ? ORDER BY id", (username,))
        elif product:
            cursor.execute("SELECT event, username, name FROM logs WHERE name = ? ORDER BY id", (product,))
        else:
            return jsonify({"status": 3, "data": "NULL"})
        logs = cursor.fetchall()
        log_dict = {}
        for i, row in enumerate(logs, start=1):
            log_dict[i] = {"event": row[0], "user": row[1], "name": row[2]}
        return jsonify({"status": 1, "data": log_dict})
    except Exception:
        return jsonify({"status": 3, "data": "NULL"})
    finally:
        conn.close()

@app.route('/log_action', methods=['POST'])
def log_action():
    data = request.form
    event = data.get('event')
    username = data.get('user')
    name = data.get('name')
    if not name:
        name = "NULL"
    if not event or not username:
        return jsonify({"status": "error"})
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO logs (event, username, name) VALUES (?, ?, ?)", (event, username, name if name else 'NULL'))
        conn.commit()
    except Exception:
        return jsonify({"status": "error"})
    finally:
        conn.close()
    return jsonify({"status": "success"})

@app.route('/clear', methods=['GET'])
def clear_database():
    if os.path.exists(db_name):
        os.remove(db_name)
        global db_flag
        db_flag = False
        return jsonify({"status": 1})
    else:
        return jsonify({"status": 2})