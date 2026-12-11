
from flask import Flask, request, jsonify, session, send_from_directory
import sqlite3
import bcrypt
import os
import hmac
import uuid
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

ACTIVE_MINUTES = 5


# --------------------------------------------------
# DATABASE CONNECTION
# --------------------------------------------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


# --------------------------------------------------
# CREATE TABLES
# --------------------------------------------------

def create_table():
    connection = get_db()

    try:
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

        connection.execute("""
            CREATE TABLE IF NOT EXISTS active_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_token TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_active_sessions_last_seen
            ON active_sessions(last_seen)
        """)

        # SVLP Main Administrator
        connection.execute("""
            CREATE TABLE IF NOT EXISTS svlp_admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Registered schools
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

        # One administrator account for each school
        connection.execute("""
            CREATE TABLE IF NOT EXISTS school_admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                school_id INTEGER NOT NULL UNIQUE,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (school_id) REFERENCES schools(id)
            )
        """)

        connection.commit()

    finally:
        connection.close()


# --------------------------------------------------
# LOGIN PROTECTION
# --------------------------------------------------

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


# --------------------------------------------------
# UPDATE USER ACTIVITY
# --------------------------------------------------

@app.before_request
def update_user_activity():
    user_id = session.get("user_id")
    session_token = session.get("session_token")

    if not user_id or not session_token:
        return

    connection = get_db()

    try:
        connection.execute("""
            UPDATE active_sessions
            SET last_seen = CURRENT_TIMESTAMP
            WHERE session_token = ? AND user_id = ?
        """, (session_token, user_id))

        connection.execute("""
            DELETE FROM active_sessions
            WHERE last_seen < datetime('now', '-5 minutes')
        """)

        connection.commit()

    finally:
        connection.close()


# --------------------------------------------------
# ALLOWED HTML PAGES
# --------------------------------------------------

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

    # School Admin pages
    "school-login.html",
    "school-dashboard.html",
    "school-students.html",
    "school-teachers.html",
    "school-announcements.html",
    "school-classes.html",

    # SVLP Main Admin pages
    "svlp-admin-login.html",
    "svlp-admin-dashboard.html",
    "svlp-admin-schools.html",
}


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


# --------------------------------------------------
# SERVE HTML PAGES
# --------------------------------------------------

@app.route("/<path:filename>")
def serve_page(filename):

    if filename not in allowed_pages:
        return jsonify({
            "error": "Page not found."
        }), 404

    # Student pages
    if filename == "student-dashboard.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            return jsonify({
                "error": "Access denied."
            }), 403

    # Teacher pages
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
                "error": "Access denied."
            }), 403

    # School Admin pages
    school_admin_pages = {
        "school-dashboard.html",
        "school-students.html",
        "school-teachers.html",
        "school-announcements.html",
        "school-classes.html"
    }

    if filename in school_admin_pages:

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "school-login.html"
            )

        if session.get("role") != "school_admin":
            return jsonify({
                "error": "Access denied."
            }), 403

    # SVLP Main Admin pages
    main_admin_pages = {
        "svlp-admin-dashboard.html",
        "svlp-admin-schools.html"
    }

    if filename in main_admin_pages:

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "svlp-admin-login.html"
            )

        if session.get("role") != "svlp_admin":
            return jsonify({
                "error": "Access denied."
            }), 403

    return send_from_directory(BASE_DIR, filename)


# --------------------------------------------------
# COMMON ACCOUNT REGISTRATION
# --------------------------------------------------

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
            "error": "Please enter a valid full name."
        }), 400

    if (
        not email
        or len(email) > 254
        or "@" not in email
        or "." not in email.split("@")[-1]
    ):
        return jsonify({
            "error": "Please enter a valid email address."
        }), 400

    if not username or len(username) > 50:
        return jsonify({
            "error": "Username must contain 1 to 50 characters."
        }), 400

    if (
        len(password) < 8
        or len(password.encode("utf-8")) > 72
    ):
        return jsonify({
            "error": "Password must be at least 8 characters."
        }), 400

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    connection = get_db()

    try:
        connection.execute("""
            INSERT INTO users
            (username, password_hash, role, full_name, email)
            VALUES (?, ?, ?, ?, ?)
        """, (
            username,
            password_hash,
            role,
            full_name,
            email
        ))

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


# --------------------------------------------------
# STUDENT REGISTRATION
# --------------------------------------------------

@app.route("/register", methods=["POST"])
def register():

    data = request.get_json(silent=True) or {}

    if data.get("role", "student") != "student":
        return jsonify({
            "error": "Only student registration is available here."
        }), 403

    return create_account(data, "student")


# --------------------------------------------------
# TEACHER REGISTRATION
# --------------------------------------------------

@app.route("/teacher-register", methods=["POST"])
def teacher_register():

    data = request.get_json(silent=True) or {}

    saved_code = os.environ.get("TEACHER_INVITE_CODE")
    entered_code = data.get("invite_code")

    if not saved_code:
        return jsonify({
            "error": "Teacher registration is not configured yet."
        }), 503

    if (
        not isinstance(entered_code, str)
        or not hmac.compare_digest(entered_code, saved_code)
    ):
        return jsonify({
            "error": "Invalid teacher invitation code."
        }), 403

    return create_account(data, "teacher")


# --------------------------------------------------
# STUDENT AND TEACHER LOGIN
# --------------------------------------------------

@app.route("/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    username = data.get("username")
    password = data.get("password")
    role = data.get("role")

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
    ):
        return jsonify({
            "error": "Please enter your username and password."
        }), 400

    if role not in ("student", "teacher"):
        return jsonify({
            "error": "Invalid account type."
        }), 400

    connection = get_db()

    try:
        user = connection.execute("""
            SELECT id, username, password_hash, role
            FROM users
            WHERE username = ? AND role = ?
        """, (username.strip(), role)).fetchone()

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

    session_token = str(uuid.uuid4())

    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["session_token"] = session_token

    connection = get_db()

    try:
        connection.execute("""
            INSERT INTO active_sessions
            (session_token, user_id, role, last_seen)
            VALUES (?, ?, ?, CURRENT_TIMESTAMP)
        """, (
            session_token,
            user["id"],
            user["role"]
        ))

        connection.commit()

    finally:
        connection.close()

    return jsonify({
        "message": "Login successful.",
        "role": user["role"]
    }), 200


# --------------------------------------------------
# SVLP MAIN ADMIN LOGIN
# --------------------------------------------------

@app.route("/svlp-admin-login", methods=["POST"])
def svlp_admin_login():

    data = request.get_json(silent=True) or {}

    username = data.get("username")
    password = data.get("password")

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
    ):
        return jsonify({
            "error": "Please enter username and password."
        }), 400

    connection = get_db()

    try:
        admin = connection.execute("""
            SELECT id, username, password_hash
            FROM svlp_admins
            WHERE username = ?
        """, (username.strip(),)).fetchone()

    finally:
        connection.close()

    if admin is None:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    try:
        password_matches = bcrypt.checkpw(
            password.encode("utf-8"),
            admin["password_hash"]
        )
    except (ValueError, TypeError):
        password_matches = False

    if not password_matches:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    session.clear()

    session["user_id"] = admin["id"]
    session["svlp_admin_id"] = admin["id"]
    session["username"] = admin["username"]
    session["role"] = "svlp_admin"

    return jsonify({
        "message": "SVLP Main Admin login successful."
    }), 200


# --------------------------------------------------
# REGISTER A NEW SCHOOL
# MAIN ADMIN ONLY
# --------------------------------------------------

@app.route("/api/svlp/schools", methods=["POST"])
@login_required("svlp_admin")
def add_school():

    data = request.get_json(silent=True) or {}

    school_name = data.get("school_name")
    school_code = data.get("school_code")
    address = data.get("address", "")
    admin_username = data.get("admin_username")
    admin_password = data.get("admin_password")

    required_values = (
        school_name,
        school_code,
        admin_username,
        admin_password
    )

    if not all(
        isinstance(value, str)
        for value in required_values
    ):
        return jsonify({
            "error": "Please fill in all required fields."
        }), 400

    school_name = school_name.strip()
    school_code = school_code.strip().upper()
    admin_username = admin_username.strip()
    address = address.strip() if isinstance(address, str) else ""

    if (
        not school_name
        or len(school_name) > 150
        or not school_code
        or len(school_code) > 30
        or not admin_username
        or len(admin_username) > 50
    ):
        return jsonify({
            "error": "Please check the school details."
        }), 400

    if (
        len(admin_password) < 8
        or len(admin_password.encode("utf-8")) > 72
    ):
        return jsonify({
            "error": "Admin password must be at least 8 characters."
        }), 400

    admin_password_hash = bcrypt.hashpw(
        admin_password.encode("utf-8"),
        bcrypt.gensalt()
    )

    connection = get_db()

    try:
        with connection:

            cursor = connection.execute("""
                INSERT INTO schools
                (school_name, school_code, address)
                VALUES (?, ?, ?)
            """, (
                school_name,
                school_code,
                address
            ))

            school_id = cursor.lastrowid

            connection.execute("""
                INSERT INTO school_admins
                (school_id, username, password_hash)
                VALUES (?, ?, ?)
            """, (
                school_id,
                admin_username,
                admin_password_hash
            ))

        return jsonify({
            "message": "School and Principal account created successfully.",
            "school_name": school_name,
            "school_code": school_code,
            "admin_username": admin_username
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "School code or admin username already exists."
        }), 409

    finally:
        connection.close()


# --------------------------------------------------
# VIEW REGISTERED SCHOOLS
# MAIN ADMIN ONLY
# --------------------------------------------------

@app.route("/api/svlp/schools", methods=["GET"])
@login_required("svlp_admin")
def get_schools():

    connection = get_db()

    try:
        schools = connection.execute("""
            SELECT
                id,
                school_name,
                school_code,
                address,
                status,
                created_at
            FROM schools
            ORDER BY id DESC
        """).fetchall()

        return jsonify({
            "schools": [
                dict(school)
                for school in schools
            ]
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# SCHOOL ADMIN LOGIN
# --------------------------------------------------

@app.route("/school-login", methods=["POST"])
def school_login():

    data = request.get_json(silent=True) or {}

    username = data.get("username")
    password = data.get("password")

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
    ):
        return jsonify({
            "error": "Please enter username and password."
        }), 400

    connection = get_db()

    try:
        admin = connection.execute("""
            SELECT
                school_admins.id,
                school_admins.username,
                school_admins.password_hash,
                school_admins.school_id,
                schools.school_name
            FROM school_admins
            JOIN schools
                ON schools.id = school_admins.school_id
            WHERE school_admins.username = ?
              AND schools.status = 'active'
        """, (username.strip(),)).fetchone()

    finally:
        connection.close()

    if admin is None:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    try:
        password_matches = bcrypt.checkpw(
            password.encode("utf-8"),
            admin["password_hash"]
        )
    except (ValueError, TypeError):
        password_matches = False

    if not password_matches:
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    session.clear()

    session["user_id"] = admin["id"]
    session["school_admin_id"] = admin["id"]
    session["school_id"] = admin["school_id"]
    session["school_name"] = admin["school_name"]
    session["username"] = admin["username"]
    session["role"] = "school_admin"

    return jsonify({
        "message": "School Admin login successful.",
        "school_name": admin["school_name"]
    }), 200


# --------------------------------------------------
# TEACHER MEMBER STATISTICS
# --------------------------------------------------

@app.route("/api/teacher/member-stats", methods=["GET"])
@login_required("teacher")
def member_stats():

    connection = get_db()

    try:
        connection.execute("""
            DELETE FROM active_sessions
            WHERE last_seen < datetime('now', '-5 minutes')
        """)

        connection.commit()

        total_students = connection.execute("""
            SELECT COUNT(*) AS total
            FROM users
            WHERE role = 'student'
        """).fetchone()["total"]

        total_teachers = connection.execute("""
            SELECT COUNT(*) AS total
            FROM users
            WHERE role = 'teacher'
        """).fetchone()["total"]

        active_students = connection.execute("""
            SELECT COUNT(DISTINCT user_id) AS total
            FROM active_sessions
            WHERE role = 'student'
            AND last_seen >= datetime('now', '-5 minutes')
        """).fetchone()["total"]

        active_teachers = connection.execute("""
            SELECT COUNT(DISTINCT user_id) AS total
            FROM active_sessions
            WHERE role = 'teacher'
            AND last_seen >= datetime('now', '-5 minutes')
        """).fetchone()["total"]

        return jsonify({
            "total_students": total_students,
            "total_teachers": total_teachers,
            "active_students": active_students,
            "active_teachers": active_teachers
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# CURRENT STUDENT DETAILS
# --------------------------------------------------

@app.route("/api/student/me", methods=["GET"])
@login_required("student")
def student_me():

    return jsonify({
        "user_id": session["user_id"],
        "username": session["username"],
        "role": session["role"]
    }), 200


# --------------------------------------------------
# CURRENT TEACHER DETAILS
# --------------------------------------------------

@app.route("/api/teacher/me", methods=["GET"])
@login_required("teacher")
def teacher_me():

    return jsonify({
        "user_id": session["user_id"],
        "username": session["username"],
        "role": session["role"]
    }), 200


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    session_token = session.get("session_token")

    if session_token:
        connection = get_db()

        try:
            connection.execute("""
                DELETE FROM active_sessions
                WHERE session_token = ?
            """, (session_token,))

            connection.commit()

        finally:
            connection.close()

    session.clear()

    return jsonify({
        "message": "Logged out successfully."
    }), 200


# --------------------------------------------------
# START APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    create_table()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
