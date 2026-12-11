import sqlite3
import bcrypt
from getpass import getpass

username = "principal001"

password = getpass("Enter a NEW Principal password: ")
confirm = getpass("Confirm the new password: ")

if password != confirm:
    print("Passwords do not match. No changes made.")
elif len(password) < 8 or len(password.encode("utf-8")) > 72:
    print("Password must be at least 8 characters and no more than 72 bytes.")
else:
    db = sqlite3.connect("school.db")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    cursor = db.execute(
        "UPDATE school_admins SET password_hash = ? WHERE username = ?",
        (hashed, username)
    )
    db.commit()

    if cursor.rowcount == 1:
        print("SUCCESS: Principal password reset!")
    else:
        print("Principal account not found.")

    db.close()
