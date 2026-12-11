
import sqlite3
import bcrypt
from pathlib import Path
from getpass import getpass

db_path = Path(__file__).resolve().parent / "school.db"

password = getpass("Create a NEW Main Admin password: ")
confirm = getpass("Confirm your NEW password: ")

if password != confirm:
    print("Passwords do not match. No changes made.")
    raise SystemExit

if len(password) < 8 or len(password.encode("utf-8")) > 72:
    print("Password must be at least 8 characters.")
    raise SystemExit

password_hash = bcrypt.hashpw(
    password.encode("utf-8"),
    bcrypt.gensalt()
)

connection = sqlite3.connect(db_path)

try:
    cursor = connection.execute("""
        UPDATE svlp_admins
        SET password_hash = ?
        WHERE username = ?
    """, (password_hash, "svlp_admin"))

    if cursor.rowcount == 1:
        connection.commit()
        print("Main Admin password reset successfully!")
    else:
        connection.rollback()
        print("Admin account not found. No changes made.")

finally:
    connection.close()
