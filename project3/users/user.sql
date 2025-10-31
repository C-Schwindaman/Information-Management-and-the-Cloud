DROP TABLE IF EXISTS users;

CREATE TABLE users (
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    username TEXT PRIMARY KEY,
    email_address TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    employee INTEGER NOT NULL
);