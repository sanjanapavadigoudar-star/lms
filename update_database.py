
import sqlite3
from pathlib import Path

DATABASE = Path(__file__).resolve().parent / "school.db"

connection = sqlite3.connect(DATABASE)

try:
    columns = [
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    ]

    if "full_name" not in columns:
        connection.execute(
            "ALTER TABLE users ADD COLUMN full_name TEXT"
        )

    if "email" not in columns:
        connection.execute(
            "ALTER TABLE users ADD COLUMN email TEXT"
        )

    connection.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        unique_student_email
        ON users(email COLLATE NOCASE)
        WHERE email IS NOT NULL AND email != ''
    """)

    connection.commit()
    print("Database updated successfully!")
    print("Student name and email columns are ready.")

except Exception as error:
    connection.rollback()
    print("Database update failed:", error)

finally:
    connection.close()
