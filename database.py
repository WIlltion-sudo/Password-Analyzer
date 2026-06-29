import sqlite3
import bcrypt

DB_NAME = "users_secure.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # Table to track historical passwords per user
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

def is_password_reused(username, new_password):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT password_hash FROM password_history WHERE username = ?", (username,))
    records = cursor.fetchall()
    conn.close()

    # Verify the new plaintext password against all stored hashes for this user
    for record in records:
        stored_hash = record[0].encode('utf-8')
        if bcrypt.checkpw(new_password.encode('utf-8'), stored_hash):
            return True # Found a match; it's a reused password
    return False

def store_password(username, password):
    # Salt and hash the password before saving
    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT INTO password_history (username, password_hash) VALUES (?, ?)", (username, password_hash))
    conn.commit()
    conn.close()
