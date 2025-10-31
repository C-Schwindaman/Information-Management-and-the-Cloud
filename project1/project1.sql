DROP TABLE IF EXISTS users;

CREATE TABLE users (
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    email_address TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL
);

DROP TABLE IF EXISTS password_history;

CREATE TABLE password_history (
    username TEXT NOT NULL,
    password TEXT NOT NULL
);