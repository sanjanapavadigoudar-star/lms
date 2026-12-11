
from flask import Flask, request, jsonify, session, send_from_directory
import sqlite3
import bcrypt
import os
import hmac
from pathlib import Path
from functools import wraps

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "school.db"

app.config["SECRET_KEY"] = os.environ.get(
    "FLASK_SECRET_KEY",
    "local-development-secret-change-before-deployment"
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# Connect to the database
def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# Create table and safely update older database columns
def create_table():
    connection = get_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash BLOB NOT NULL,
            role TEXT NOT NULL
                CHECK (role IN ('student', 'teacher'))
        )
    """)

    columns = [
        row["name"]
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
        CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique
        ON users(email)
        WHERE email IS NOT NULL AND email != ''
    """)

    connection.commit()
    connection.close()


# Check whether a user is logged in
def login_required(required_role=None):
    def decorator(function):
        @wraps(function)
        def wrapper(*args, **kwargs):
            if not session.get("user_id"):
                return jsonify({
                    "error": "Please log in first."
                }), 401

            if (
                required_role
                and session.get("role") != required_role
            ):
                return jsonify({
                    "error": "Access denied."
                }), 403

            return function(*args, **kwargs)

        return wrapper
    return decorator


# Existing HTML pages
allowed_pages = {
    "index.html",
    "student-login.html",
    "student-register.html",
    "student-dashboard.html",
    "classes.html",
    "subjects.html",
    "chapters.html",
    "lesson.html",
    "teacher-login.html",
    "teacher-register.html",
    "teacher-dashboard.html",
    "teacher-attendance.html",
    "teacher-classes.html",
    "teacher-exam-papers.html",
    "teacher-lessons.html",
    "teacher-practice.html",
    "teacher-quiz.html",
    "teacher-results.html",
    "teacher-students.html",
    "teacher-subjects.html",
    "teacher-videos.html",
}


# Home page
@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


# Serve existing HTML pages
@app.route("/<path:filename>")
def serve_page(filename):
    if filename not in allowed_pages:
        return jsonify({
            "error": "Page not found"
        }), 404

    if filename == "student-dashboard.html":
        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            return jsonify({
                "error": "Access denied"
            }), 403

    # Teacher login and registration are public pages.
    # Other teacher pages require a teacher login.
    if (
        filename.startswith("teacher-")
        and filename not in (
            "teacher-login.html",
            "teacher-register.html"
        )
    ):
        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "teacher-login.html"
            )

        if session.get("role") != "teacher":
            return jsonify({
                "error": "Access denied"
            }), 403

    return send_from_directory(BASE_DIR, filename)


# Common account registration function
def create_account(data, role):
    full_name = data.get("full_name")
    email = data.get("email")
    username = data.get("username")
    password = data.get("password")

    if not all(
        isinstance(value, str)
        for value in (full_name, email, username, password)
    ):
        return jsonify({
            "error": "Please fill in all required fields.",
            "message": "Please fill in all required fields."
        }), 400

    full_name = full_name.strip()
    email = email.strip().lower()
    username = username.strip()

    if not full_name or len(full_name) > 100:
        return jsonify({
            "error": "Please enter a valid full name.",
            "message": "Please enter a valid full name."
        }), 400

    if (
        not email
        or len(email) > 254
        or "@" not in email
        or "." not in email.split("@")[-1]
    ):
        return jsonify({
            "error": "Please enter a valid email address.",
            "message": "Please enter a valid email address."
        }), 400

    if not username or len(username) > 50:
        return jsonify({
            "error": "Username must contain 1 to 50 characters.",
            "message": "Username must contain 1 to 50 characters."
        }), 400

    if len(password) < 8:
        return jsonify({
            "error": "Password must be at least 8 characters.",
            "message": "Password must be at least 8 characters."
        }), 400

    if len(password.encode("utf-8")) > 72:
        return jsonify({
            "error": "Password is too long.",
            "message": "Password is too long."
        }), 400

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    connection = get_db()

    try:
        connection.execute(
            """
            INSERT INTO users
            (username, password_hash, role, full_name, email)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                username,
                password_hash,
                role,
                full_name,
                email
            )
        )

        connection.commit()

        return jsonify({
            "message": role.capitalize()
            + " registration successful."
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username or email already exists.",
            "message": "Username or email already exists."
        }), 409

    finally:
        connection.close()


# Register a student account
@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    if data.get("role", "student") != "student":
        return jsonify({
            "error": "Only student registration is available here."
        }), 403

    return create_account(data, "student")


# Register a teacher account using a private invitation code
@app.route("/teacher-register", methods=["POST"])
def teacher_register():
    data = request.get_json(silent=True) or {}

    saved_code = os.environ.get("TEACHER_INVITE_CODE")
    entered_code = data.get("invite_code")

    if not saved_code:
        return jsonify({
            "error": "Teacher registration is not configured yet.",
            "message": "Teacher registration is not configured yet."
        }), 503

    if (
        not isinstance(entered_code, str)
        or not hmac.compare_digest(entered_code, saved_code)
    ):
        return jsonify({
            "error": "Invalid teacher invitation code.",
            "message": "Invalid teacher invitation code."
        }), 403

    return create_account(data, "teacher")


# Log in a student or teacher
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username")
    password = data.get("password")
    role = data.get("role")

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({
            "error": "Please enter your username and password."
        }), 400

    if role not in ("student", "teacher"):
        return jsonify({
            "error": "Invalid account type."
        }), 400

    connection = get_db()

    try:
        user = connection.execute(
            """
            SELECT id, username, password_hash, role
            FROM users
            WHERE username = ? AND role = ?
            """,
            (username.strip(), role)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    try:
        password_matches = bcrypt.checkpw(
            password.encode("utf-8"),
            user["password_hash"]
        )
    except (ValueError, TypeError):
        password_matches = False

    if not password_matches:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]

    return jsonify({
        "message": "Login successful.",
        "role": user["role"]
    }), 200


# Get current student's account details
@app.route("/api/student/me", methods=["GET"])
@login_required("student")
def student_me():
    return jsonify({
        "user_id": session["user_id"],
        "username": session["username"],
        "role": session["role"]
    }), 200


# Get current teacher's account details
@app.route("/api/teacher/me", methods=["GET"])
@login_required("teacher")
def teacher_me():
    return jsonify({
        "user_id": session["user_id"],
        "username": session["username"],
        "role": session["role"]
    }), 200


# Log out
@app.route("/logout", methods=["POST"])
def logout():
    session.clear()

    return jsonify({
        "message": "Logged out successfully."
    }), 200


# Start the application
if __name__ == "__main__":
    create_table()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
