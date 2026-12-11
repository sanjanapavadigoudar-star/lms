
import sqlite3
from pathlib import Path

DATABASE = Path(__file__).resolve().parent / "school.db"

connection = sqlite3.connect(DATABASE)
connection.row_factory = sqlite3.Row

students = connection.execute("""
    SELECT id, full_name, email, username
    FROM users
    WHERE role = 'student'
    ORDER BY id
""").fetchall()

print("\n========== STUDENT REGISTRATION REPORT ==========")
print("Total registered students:", len(students))
print("------------------------------------------------")

for student in students:
    print("ID:", student["id"])
    print("Name:", student["full_name"])
    print("Email:", student["email"])
    print("Username:", student["username"])
    print("------------------------------------------------")

connection.close()
