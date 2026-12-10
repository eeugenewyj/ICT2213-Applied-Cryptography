import psycopg2
import os
from dotenv import load_dotenv

load_dotenv()

conn = psycopg2.connect(
    host="localhost",
    port=int(os.getenv("DB_PORT", "5433")),
    database=os.getenv("DB_NAME"),
    user=os.getenv("DB_USER"),
    password=os.getenv("DB_PASSWORD")
)
cur = conn.cursor()

print("\n=== USERS TABLE ===")
cur.execute("SELECT id, username, password_hash FROM users")
for row in cur.fetchall():
    print(f"  ID: {row[0]} | Username: {row[1]} | Password Hash: {row[2][:40]}...")

print("\n=== FILES TABLE (encrypted_data) ===")
cur.execute("SELECT id, filename, encrypted_data FROM files")
for row in cur.fetchall():
    print(f"  ID: {row[0]} | Filename: {row[1]} | Data (first 40 bytes): {row[2][:40]}")

print("\n=== FILE ACCESS TABLE (wrapped keys) ===")
cur.execute("SELECT file_id, user_id, encrypted_file_key FROM file_access")
for row in cur.fetchall():
    print(f"  File: {row[0]} | User: {row[1]} | Encrypted Key: {row[2][:40]}...")

cur.close()
conn.close()
