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

@app.route('/search', methods=['GET'])
def search():
    token = request.headers.get("Authorization")
    data = verify_jwt(token)
    username = data.get("username")
    if username == "NULL":
        return jsonify({"status": 2, "data": "NULL"})
    args = request.args
    product_name = args.get('product_name')
    category = args.get('category')
    if (product_name and category) or (not product_name and not category):
        return jsonify({"status": 3, "data": "NULL"})
    if product_name:
        r = requests.get("http://products:5000/get_product", params={"product_name": product_name})
    else:
        r = requests.get("http://products:5000/get_category", params={"category": category})
    if not r.json().get("data"):
        return jsonify({"status": 3, "data": "NULL"})
    products = r.json()["data"]
    requests.post(url="http://logs:5000/log_action", data={"event": "search", "user": username, "name": product_name})
    return jsonify({"status": 1, "data": products})

@app.route('/clear', methods=['GET'])
def clear_database():
    return jsonify({"status": 2})