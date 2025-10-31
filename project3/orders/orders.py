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
key_file = "key.txt"

with open(key_file, 'r') as f:
    secret_key = f.read()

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

@app.route('/order', methods=['POST'])
def order():
    token = request.headers.get("Authorization")
    data = verify_jwt(token)
    username = data.get("username")
    if username == "NULL":
        return jsonify({"status": 2, "cost": "NULL"})
    order_data = request.form
    if not order_data or 'order' not in order_data:
        return jsonify({"status": 3, "cost": "NULL"})
    products = json.loads(order_data['order'])
    total_cost = 0.0
    for item in products:
        product_name = item.get('product')
        quantity = item.get('quantity')
        if not product_name:
            return jsonify({"status": 3, "cost": "NULL"})
        try:
            r = requests.get("http://products:5000/get_product", params={"product_name": product_name})
            prod_data = r.json()
            if not prod_data.get('data'):
                return jsonify({"status": 3, "cost": "NULL"})
        except Exception:
            return jsonify({"status": 3, "cost": "NULL"})
        product_info = prod_data['data'][0]
        price = product_info.get('price')
        if not price:
            return jsonify({"status": 3, "cost": "NULL"})
        total_cost += price * quantity
    requests.post(url="http://logs:5000/log_action", data={"event": "order", "user": username, "name": "NULL"})
    return jsonify({"status": 1, "cost": "{:.2f}".format(total_cost)})

@app.route('/clear', methods=['GET'])
def clear_database():
    return jsonify({"status": 2})