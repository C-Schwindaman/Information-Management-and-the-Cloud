import sqlite3
import os
import hashlib
import hmac
import json
import base64
from flask import Flask, request, jsonify

app = Flask(__name__)
db_name = "project2.db"
sql_file = "project2.sql"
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
    conn.execute('PRAGMA foreign_keys = ON;')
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

def generate_jwt(username, moderator):
    global secret_key
    header = {"alg": "HS256", "typ": "JWT"}
    if str(moderator) == "1":
        payload = {"username": username, "moderator": "True"}
    else:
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

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.form
    first_name = data.get('first_name')
    last_name = data.get('last_name')
    username = data.get('username')
    email_address = data.get('email_address')
    password = data.get('password')
    salt = data.get('salt')
    moderator = data.get('moderator')
    critic = data.get('critic')
    if not all([first_name, last_name, username, email_address, password, salt, moderator, critic]):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    if not is_valid_password(password, first_name, last_name, username):
        return jsonify({"status": 4, "pass_hash": "NULL"})
    password_hash = hash_password(password, salt)
    if str(moderator) == "True":
        moderator = 1
    else:
        moderator = 0
    if str(critic) == "True":
        critic = 1
    else:
        critic = 0
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO users (first_name, last_name, username, email, moderator, critic, password_hash, salt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",(first_name, last_name, username, email_address, moderator, critic, password_hash, salt))
        cursor.execute("INSERT INTO password_history VALUES (?, ?)", (username, password_hash))
        conn.commit()
        return jsonify({"status": 1, "pass_hash": password_hash})
    except sqlite3.IntegrityError as e:
        if "UNIQUE constraint failed: users.username" in str(e):
            return jsonify({"status": 2, "pass_hash": "NULL"})
        if "UNIQUE constraint failed: users.email" in str(e):
            return jsonify({"status": 3, "pass_hash": "NULL"})
    finally:
        conn.close()

@app.route('/create_movie', methods=['POST'])
def create_movie():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"status": 2})
    user_data = verify_jwt(token)
    if user_data.get("username") == "NULL":
        return jsonify({"status": 2})
    if user_data.get("moderator") != "True":
        return jsonify({"status": 2})
    data = request.form
    title = data.get("title")
    synopsis = data.get("synopsis")
    movie_id = data.get("movie_id")
    if not all([title, synopsis, movie_id]):
        return jsonify({"status": 2})
    try:
        movie_id = int(movie_id)
    except ValueError:
        return jsonify({"status": 2})
    genres_json = data.get("genre")
    genres = []
    if genres_json:
        try:
            genres_obj = json.loads(genres_json)
            genres = list(genres_obj.values())
        except Exception:
            return jsonify({"status": 2})
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO movies (movie_id, title, synopsis) VALUES (?, ?, ?)",(movie_id, title, synopsis))
        for genre in genres:
            cursor.execute("INSERT INTO genres (genre_name) VALUES (?)", (genre,))
            cursor.execute("SELECT genre_id FROM genres WHERE genre_name = ?", (genre,))
            row = cursor.fetchone()
            if not row:
                continue
            genre_id = row[0]
            cursor.execute("INSERT INTO movie_genres (movie_id, genre_id) VALUES (?, ?)", (movie_id, genre_id))
        conn.commit()
        return jsonify({"status": 1})
    except Exception:
        return jsonify({"status": 2})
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
        cursor.execute("SELECT password_hash, salt, moderator FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
    except Exception:
        return jsonify({"status": 2, "jwt": "NULL"})
    finally:
        conn.close()
    if result:
        stored_hash, salt, moderator = result
        input_hash = hashlib.sha256((password + salt).encode("utf-8")).hexdigest()
        if stored_hash == input_hash:
            token = generate_jwt(username, moderator)
            return jsonify({"status": 1, "jwt": token})
    return jsonify({"status": 2, "jwt": "NULL"})

@app.route("/review", methods=["POST"])
def review_movie():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"status": 2})
    user_data = verify_jwt(token)
    username = user_data.get("username")
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
        result = cursor.fetchone()
    except Exception:
        return jsonify({"status": 2})
    finally:
        conn.close()
    user_id = result[0] if result else None
    if user_id is None:
        return jsonify({"status": 2})
    data = request.form
    rating = data.get("rating")
    review_text = data.get("text")
    movie_id = data.get("movie_id")
    review_id = data.get("review_id")
    try:
        rating = int(rating)
        movie_id = int(movie_id)
        review_id = int(review_id)
        if rating < 0 or rating > 5:
            return jsonify({"status": 2})
    except ValueError:
        return jsonify({"status": 2})
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM movies WHERE movie_id = ?", (movie_id,))
        if not cursor.fetchone():
            return jsonify({"status": 2})
        cursor.execute("INSERT INTO reviews (review_id, user_id, movie_id, rating, review_text) VALUES (?, ?, ?, ?, ?)",(review_id, user_id, movie_id, rating, review_text),)
        conn.commit()
        return jsonify({"status": 1})
    except Exception:
        return jsonify({"status": 2})
    finally:
        conn.close()

@app.route("/view_movie/<movie_id>", methods=["GET"])
def view_movie(movie_id):
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"status": 2, "data": "NULL"})
    user_data = verify_jwt(token)
    if not user_data:
        return jsonify({"status": 2, "data": "NULL"})
    params = request.args
    requested_fields = {key for key, value in params.items() if value.lower() == "true"}
    if not requested_fields:
        return jsonify({"status": 2, "data": "NULL"})
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        cursor.execute("SELECT title, synopsis FROM movies WHERE movie_id = ?", (movie_id,))
        movie = cursor.fetchone()
        if not movie:
            return jsonify({"status": 2, "data": "NULL"})
        response_data = {}
        if "title" in requested_fields:
            response_data["title"] = movie[0]
        if "synopsis" in requested_fields:
            response_data["synopsis"] = movie[1]
        if "genre" in requested_fields:
            cursor.execute("SELECT genre_name FROM genres INNER JOIN movie_genres ON genres.genre_id = movie_genres.genre_id WHERE movie_genres.movie_id = ?",(movie_id,),)
            genres = [row[0] for row in cursor.fetchall()]
            response_data["genre"] = genres
        if "critic" in requested_fields or "audience" in requested_fields or "reviews" in requested_fields:
            cursor.execute("SELECT users.username, users.critic, reviews.rating, reviews.review_text FROM reviews INNER JOIN users ON reviews.user_id = users.user_id WHERE reviews.movie_id = ?",(movie_id,),)
            reviews = cursor.fetchall()
            critic_ratings = []
            audience_ratings = []
            review_list = []
            for username, is_critic, rating, text in reviews:
                if is_critic:
                    critic_ratings.append(rating)
                else:
                    audience_ratings.append(rating)
                if "reviews" in requested_fields:
                    review_list.append({"user": username, "rating": str(rating), "text": text})
            if "critic" in requested_fields:
                critic_average = round(sum(critic_ratings) / len(critic_ratings), 2) if critic_ratings else 0.00
                response_data["critic"] = "{:.2f}".format(critic_average)
            if "audience" in requested_fields:
                audience_average = round(sum(audience_ratings) / len(audience_ratings), 2) if audience_ratings else 0.00
                response_data["audience"] = "{:.2f}".format(audience_average)
            if "reviews" in requested_fields:
                response_data["reviews"] = review_list
        return jsonify({"status": 1, "data": response_data})
    except Exception:
        return jsonify({"status": 2, "data": "NULL"})
    finally:
        conn.close()

@app.route("/delete", methods=["POST"])
def delete():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"status": 2})
    user_data = verify_jwt(token)
    if not user_data:
        return jsonify({"status": 2})
    username = user_data["username"]
    if "moderator" in user_data:
        is_moderator = user_data["moderator"]
    else:
        is_moderator = False
    data = request.form
    if not data:
        return jsonify({"status": 2})
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        if "username" in data:
            if data["username"] != username:
                return jsonify({"status": 2})
            cursor.execute("DELETE FROM users WHERE username = ?", (username,))
            conn.commit()
            return jsonify({"status": 1})
        elif "review_id" in data:
            review_id = data["review_id"]
            cursor.execute("SELECT user_id FROM reviews WHERE review_id = ?", (review_id,))
            review = cursor.fetchone()
            if not review:
                return jsonify({"status": 2})
            review_owner_id = review[0]
            cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
            user_id = cursor.fetchone()[0]
            if is_moderator or user_id == review_owner_id:
                cursor.execute("DELETE FROM reviews WHERE review_id = ?", (review_id,))
                conn.commit()
                return jsonify({"status": 1})
            return jsonify({"status": 2})
        return jsonify({"status": 2})
    except Exception:
        return jsonify({"status": 2})
    finally:
        conn.close()

@app.route("/search", methods=["GET"])
def search():
    token = request.headers.get("Authorization")
    if not token:
        return jsonify({"status": 2, "data": "NULL"})
    user_data = verify_jwt(token)
    if not user_data:
        return jsonify({"status": 2, "data": "NULL"})
    feed = request.args.get("feed")
    genre = request.args.get("genre")
    try:
        conn = sqlite3.connect(db_name)
        cursor = conn.cursor()
        if feed and feed.lower() == "true":
            cursor.execute("SELECT movie_id, title, synopsis FROM movies ORDER BY movie_id DESC LIMIT 5")
            movies = cursor.fetchall()
        elif genre:
            cursor.execute("SELECT genre_id FROM genres WHERE genre_name = ?", (genre,))
            genre_row = cursor.fetchone()
            if not genre_row:
                return jsonify({"status": 2, "data": "NULL"})
            genre_id = genre_row[0]
            cursor.execute("SELECT movies.movie_id, movies.title, movies.synopsis FROM movies INNER JOIN movie_genres ON movies.movie_id = movie_genres.movie_id WHERE movie_genres.genre_id = ?", (genre_id,))
            movies = cursor.fetchall()
        else:
            return jsonify({"status": 2, "data": "NULL"})
        movie_data = {}
        for movie_id, title, synopsis in movies:
            response_data = {"title": title, "synopsis": synopsis, "genre": [], "critic": "0.00", "audience": "0.00", "reviews": []}
            cursor.execute("SELECT genre_name FROM genres INNER JOIN movie_genres ON genres.genre_id = movie_genres.genre_id WHERE movie_genres.movie_id = ?", (movie_id,))
            response_data["genre"] = [row[0] for row in cursor.fetchall()]
            cursor.execute("SELECT users.username, users.critic, reviews.rating, reviews.review_text FROM reviews INNER JOIN users ON reviews.user_id = users.user_id WHERE reviews.movie_id = ?", (movie_id,))
            reviews = cursor.fetchall()
            critic_ratings = []
            audience_ratings = []
            review_list = []
            for username, is_critic, rating, text in reviews:
                if is_critic:
                    critic_ratings.append(rating)
                else:
                    audience_ratings.append(rating)
                review_list.append({"user": username, "rating": str(rating), "text": text})
            if critic_ratings:
                response_data["critic"] = "{:.2f}".format(sum(critic_ratings) / len(critic_ratings))
            if audience_ratings:
                response_data["audience"] = "{:.2f}".format(sum(audience_ratings) / len(audience_ratings))
            response_data["reviews"] = review_list
            movie_data[movie_id] = response_data
        return jsonify({"status": 1, "data": movie_data})
    except Exception:
        return jsonify({"status": 2, "data": "NULL"})
    finally:
        conn.close()

@app.route('/clear', methods=['GET'])
def clear_database():
    try:
        os.remove(db_name)
        global db_flag
        db_flag = False
        return jsonify({"status": "success", "message": "Database reset"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})