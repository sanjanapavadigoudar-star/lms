import sqlite3

db = sqlite3.connect("school.db")
db.execute("PRAGMA foreign_keys = ON")

count = db.execute("SELECT COUNT(*) FROM school_admins").fetchone()[0]

if count != 0:
    print("STOP: Existing Principal accounts found. No changes made.")
else:
    db.execute("DROP TABLE school_admins")
    db.execute("""
        CREATE TABLE school_admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            school_id INTEGER NOT NULL UNIQUE,
            username TEXT NOT NULL UNIQUE,
            password_hash BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (school_id) REFERENCES schools(id)
        )
    """)
    db.commit()
    print("SUCCESS: Principal table fixed!")

db.close()
