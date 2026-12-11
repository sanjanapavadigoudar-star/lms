
import sqlite3
import bcrypt
from pathlib import Path
from getpass import getpass

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "school.db"


def setup():
    connection = sqlite3.connect(DATABASE)
    connection.execute("PRAGMA foreign_keys = ON")

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS svlp_admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS schools (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                school_name TEXT NOT NULL,
                school_code TEXT NOT NULL UNIQUE,
                address TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS school_admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                school_id INTEGER NOT NULL UNIQUE,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (school_id)
                    REFERENCES schools(id)
            )
        """)

        connection.commit()

        existing = connection.execute(
            "SELECT id FROM svlp_admins LIMIT 1"
        ).fetchone()

        if existing:
            print("SVLP Main Admin already exists.")
            return

        print("\n===== SVLP MAIN ADMIN SETUP =====")

        username = input("Create Main Admin username: ").strip()

        if not username or len(username) > 50:
            print("Enter a username between 1 and 50 characters.")
            return

        password = getpass("Create Main Admin password: ")
        confirm = getpass("Confirm password: ")

        if password != confirm:
            print("Passwords do not match.")
            return

        if len(password) < 8 or len(password.encode("utf-8")) > 72:
            print("Password must be at least 8 characters and at most 72 bytes.")
            return

        password_hash = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        )

        connection.execute("""
            INSERT INTO svlp_admins (username, password_hash)
            VALUES (?, ?)
        """, (username, password_hash))

        connection.commit()

        print("\nSVLP Main Admin created successfully!")
        print("Username:", username)
        print("Keep your password private.")

    except sqlite3.Error as error:
        print("Database error:", error)

    finally:
        connection.close()


if __name__ == "__main__":
    setup()
