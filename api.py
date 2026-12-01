from flask import Flask, request, jsonify
import sqlite3
import time
import secrets

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        telegram_id INTEGER UNIQUE,
        key TEXT UNIQUE,
        hwid TEXT,
        token TEXT,
        expires_at INTEGER,
        created_at INTEGER
    )""")
    conn.commit()
    conn.close()

@app.route("/ping", methods=["GET"])
def ping():
    return jsonify({"status": "ok"})

@app.route("/auth", methods=["POST"])
def auth():
    init_db()
    data = request.json
    key = data.get("key", "").strip()
    hwid = data.get("hwid", "").strip()
    
    if not key or not hwid:
        return jsonify({"status": "error", "message": "Пустой ключ или HWID"}), 400
    
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE key = ?", (key,))
    row = c.fetchone()
    
    if not row:
        conn.close()
        return jsonify({"status": "error", "message": "Ключ не найден"}), 403
    
    if row["expires_at"] < int(time.time()):
        conn.close()
        return jsonify({"status": "error", "message": "Подписка истекла"}), 403
    
    if row["hwid"] is None:
        c.execute("UPDATE users SET hwid = ? WHERE key = ?", (hwid, key))
        conn.commit()
    elif row["hwid"] != hwid:
        conn.close()
        return jsonify({"status": "error", "message": "HWID не совпадает"}), 403
    
    token = secrets.token_hex(32)
    c.execute("UPDATE users SET token = ? WHERE key = ?", (token, key))
    conn.commit()
    conn.close()
    return jsonify({"status": "ok", "token": token})

@app.route("/check", methods=["POST"])
def check():
    data = request.json
    token = data.get("token", "").strip()
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE token = ?", (token,))
    row = c.fetchone()
    conn.close()
    if not row or row["expires_at"] < int(time.time()):
        return jsonify({"status": "error", "message": "Токен недействителен"}), 403
    return jsonify({"status": "ok"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)