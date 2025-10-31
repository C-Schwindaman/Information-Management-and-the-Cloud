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
db_name = "user.db"
sql_file = "user.sql"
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

def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode()).hexdigest()

def is_valid_password(password, first_name, last_name, username):
    if len(password) < 8:
        return False
    upperCase = False
    lowerCase = False
    digit = False
    for c in password:
        if c.isupper():
            upperCase = True
        if c.islower():
            lowerCase = True
        if c.isdigit():
            digit = True
    if not upperCase or not lowerCase or not digit:
        return False
    if username in password or first_name in password or last_name in password:
        return False
    return True

def generate_jwt(username):
    global secret_key
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"username": username}
    header_b64 = base64.urlsafe_b64encode(json.dumps(header).encode("utf-8")).decode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")
    if isinstance(secret_key, bytes):
        secret_key = secret_key.decode("utf-8")
    signature = hmac.new(secret_key.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{header_b64}.{payload_b64}.{signature}"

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

@app.route('/', methods=['GET'])
def index():
    return "Server is running"

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.form
    first_name = data.get('first_name')
    last_name = data.get('last_name')
    username = data.get('username')
    email_address = data.get('email_address')
    employee = data.get('employee')
    password = data.get('password')
    salt = data.get('salt')
    if not all([first_name, last_name, username, email_address, password, salt, employee]):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    if not is_valid_password(password, first_name, last_name, username):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    if employee.lower() == "true":
        employee_bool = 1
    else:
        employee_bool = 0
    password_hash = hash_password(password, salt)
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)",(first_name, last_name, username, email_address, password_hash, salt, employee_bool))
        conn.commit()
        requests.post(url="http://logs:5000/log_action", data={"event": "user_creation", "user": username, "name": "NULL"})
        return jsonify({"status": 1, "pass_hash": password_hash})
    except sqlite3.IntegrityError as e:
        if "UNIQUE constraint failed: users.username" in str(e):
            return jsonify({"status": 2, "pass_hash": "NULL"})
        if "UNIQUE constraint failed: users.email_address" in str(e):
            return jsonify({"status": 3, "pass_hash": "NULL"})
    finally:
        conn.close()

@app.route("/login", methods=["POST"])
def login():
    data = request.form
    username = data.get("username")
    password = data.get("password")
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT password_hash, salt FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
    except Exception:
        return jsonify({"status": 2, "jwt": "NULL"})
    finally:
        conn.close()
    if result:
        stored_hash, salt = result
        input_hash = hashlib.sha256((password + salt).encode("utf-8")).hexdigest()
        if stored_hash == input_hash:
            token = generate_jwt(username)
            requests.post(url="http://logs:5000/log_action", data={"event": "login", "user": username, "name": "NULL"})
            return jsonify({"status": 1, "jwt": token})
    return jsonify({"status": 2, "jwt": "NULL"})

@app.route('/is_employee', methods=['GET'])
def is_employee():
    username = request.headers.get("Authorization")
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT employee FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return jsonify({"is_employee": row[0]})
    except Exception as e:
        return jsonify({"error": str(e)})
    finally:
        conn.close()

@app.route('/clear', methods=['GET'])
def clear_database():
    if os.path.exists(db_name):
        os.remove(db_name)
        global db_flag
        db_flag = False
        return jsonify({"status": 1})
    else:
        return jsonify({"status": 2})