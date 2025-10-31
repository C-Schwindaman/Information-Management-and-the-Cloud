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
db_name = "products.db"
sql_file = "products.sql"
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

@app.route('/create_product', methods=['POST'])
def create_product():
    token = request.headers.get("Authorization")
    data = verify_jwt(token)
    username = data.get("username")
    if not username or not is_employee(username):
        return jsonify({"status": 2})
    data = request.form
    name = data.get("name")
    price = data.get("price")
    category = data.get("category")
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO products VALUES (?, ?, ?, ?)",(name, price, category, username))
        conn.commit()
        requests.post(url="http://logs:5000/log_action", data={"event": "product_creation", "user": username, "name": name})
        return jsonify({"status": 1})
    except Exception:
        return jsonify({"status": 2})
    finally:
        conn.close()

@app.route('/edit_product', methods=['POST'])
def edit_product():
    token = request.headers.get("Authorization")
    data = verify_jwt(token)
    username = data.get("username")
    if not username:
        return jsonify({"status": 2})
    if not is_employee(username):
        return jsonify({"status": 3})
    data = request.form
    name = data.get("name")
    new_price = data.get("new_price")
    new_category = data.get("new_category")
    conn = get_db()
    cursor = conn.cursor()
    try:
        if new_price is not None:
            cursor.execute("UPDATE products SET price = ? WHERE name = ?", (new_price, name))
            cursor.execute("UPDATE products SET last_mod = ? WHERE name = ?", (username, name))
        elif new_category is not None:
            cursor.execute("UPDATE products SET category = ? WHERE name = ?", (new_category, name))
            cursor.execute("UPDATE products SET last_mod = ? WHERE name = ?", (username, name))
        else:
            return jsonify({"status": 2})
        conn.commit()
        requests.post(url="http://logs:5000/log_action", data={"event": "product_edit", "user": username, "name": name})
        return jsonify({"status": 1})
    except Exception:
        return jsonify({"status": 2})
    finally:
        conn.close()

@app.route('/get_product', methods=['GET'])
def get_product():
    args = request.args
    product_name = args.get('product_name')
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM products WHERE name = ?", (product_name,))
        rows = cursor.fetchall()
        final_list = []
        for row in rows:
            final_list.append({"product_name": row[0], "price": row[1], "category": row[2], "last_mod": row[3]})
        return jsonify({"data": final_list})
    except Exception as e:
        return jsonify({"error": str(e)})
    finally:
        conn.close()

@app.route('/get_category', methods=['GET'])
def get_category():
    args = request.args
    category = args.get('category')
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT * FROM products WHERE category = ?", (category,))
        rows = cursor.fetchall()
        final_list = []
        for row in rows:
            final_list.append({"product_name": row[0], "price": row[1], "category": row[2], "last_mod": row[3]})
        return jsonify({"data": final_list})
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