import sqlite3
import os
import hashlib
import hmac
import json
import base64
from flask import Flask, request, jsonify

app = Flask(__name__)
db_name = "project1.db"
sql_file = "project1.sql"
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

@app.route('/', methods=(['GET']))
def index():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM test;")
    result = cursor.fetchall()
    conn.close()
    return result

@app.route('/test_get', methods=(['GET', 'POST']))
def test_get():
    result = request.args.get('numbers')
    return result

@app.route('/test_post', methods=(['POST']))
def test_post():
    result = request.form
    return result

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

def generate_jwt(username, access):
    global secret_key
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"username": username, "access": str(access)}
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
            return {"username": "NULL", "access": "False"}
        payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "==").decode("utf-8"))
        return payload
    except:
        return {"username": "NULL", "access": "False"}

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.form
    first_name = data.get('first_name')
    last_name = data.get('last_name')
    username = data.get('username')
    email_address = data.get('email_address')
    password = data.get('password')
    salt = data.get('salt')
    if not all([first_name, last_name, username, email_address, password, salt]):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    if not is_valid_password(password, first_name, last_name, username):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    password_hash = hash_password(password, salt)
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",(first_name, last_name, username, email_address, password_hash, salt))
        cursor.execute("INSERT INTO password_history VALUES (?, ?)",(username, password_hash))
        conn.commit()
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
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT password_hash, salt FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
    except:
        return jsonify({"status": 2, "jwt": "NULL"})
    finally:
        conn.close()
    if result:
        stored_hash, salt = result
        input_hash = hashlib.sha256((password + salt).encode("utf-8")).hexdigest()
        if stored_hash == input_hash:
            token = generate_jwt(username, True)
            return jsonify({"status": 1, "jwt": token})
    return jsonify({"status": 2, "jwt": "NULL"})

@app.route("/update", methods=["POST"])
def update_user():
    data = request.form
    token = data.get("jwt")
    payload = verify_jwt(token)
    if not payload:
        return jsonify({"status": 3})
    username = data.get("username")
    new_username = data.get("new_username")
    new_password = data.get("new_password")
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT salt FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
        if not result:
            return jsonify({"status": 2})
        salt = result[0]
        if new_password:
            hashed_new_password = hashlib.sha256((new_password + salt).encode("utf-8")).hexdigest()
            cursor.execute("SELECT * FROM password_history WHERE username = ? AND password = ?",(username, hashed_new_password))
            if cursor.fetchone():
                return jsonify({"status": 2})
            cursor.execute("UPDATE users SET password_hash = ? WHERE username = ?",(hashed_new_password, username))
            cursor.execute("INSERT INTO password_history VALUES (?, ?)",(username, hashed_new_password))
        if new_username:
            cursor.execute("UPDATE users SET username = ? WHERE username = ?", (new_username, username))
        conn.commit()
        return jsonify({"status": 1})
    except:
        return jsonify({"status": 2})
    finally:
        conn.close()

@app.route("/view", methods=["POST"])
def view_user():
    data = request.form
    token = data.get("jwt")
    payload = verify_jwt(token)
    access = payload.get("access")
    username = payload.get("username")
    if not access:
        return jsonify({"status": 2, "data": "NULL"})
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT first_name, last_name, email_address FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
    except:
        return jsonify({"status": 2, "data": "NULL"})
    finally:
        conn.close()
    if not result:
        return jsonify({"status": 2, "data": "NULL"})
    return jsonify({"status": 1, "data": {"first_name": result[0], "last_name": result[1], "email_address": result[2], "username": username}})

@app.route('/clear', methods=['GET'])
def clear_database():
    os.remove("project1.db")
    global db_flag
    db_flag = False