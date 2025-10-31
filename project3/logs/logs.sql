DROP TABLE IF EXISTS logs;

CREATE TABLE logs (
    id INTEGER PRIMARY KEY,
    event TEXT NOT NULL,
    username TEXT NOT NULL,
    name TEXT NOT NULL
);