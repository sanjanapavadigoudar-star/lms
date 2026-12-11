import sqlite3
import bcrypt
from getpass import getpass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "school.db"
USERNAME = "principal001"

password = getpass("Enter a NEW Principal password: ")
confirm = getpass("Confirm the new password: ")

if password != confirm:
    print("Passwords do not match. No changes made.")
elif len(password) < 8 or len(password.encode("utf-8")) > 72:
    print("Password must be at least 8 characters and no more than 72 bytes.")
else:
    db = sqlite3.connect(DATABASE)
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    cursor = db.execute(
        "UPDATE school_admins SET password_hash = ? WHERE username = ?",
        (hashed, USERNAME)
    )

    if cursor.rowcount == 1:
        db.commit()
        print("SUCCESS: Principal password reset!")
        print("Username:", USERNAME)
        print("The new password remains hidden for security.")
    else:
        db.rollback()
        print("Principal account not found.")

    db.close()
