
from flask import Flask, request, jsonify, session, send_from_directory, redirect
import json
import sqlite3
import bcrypt
import os
import hmac
import uuid
import shutil
import tempfile
from pathlib import Path
from functools import wraps
from datetime import datetime

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
DATABASE = Path(os.environ.get("DATABASE_PATH", BASE_DIR / "school.db"))

if os.environ.get("VERCEL"):
    DATABASE = Path(tempfile.gettempdir()) / "learning-platform-school.db"
    bundled_database = BASE_DIR / "school.db"

    if not DATABASE.exists() and bundled_database.exists():
        shutil.copy2(bundled_database, DATABASE)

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
# DATABASE TABLES AND MIGRATIONS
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

        user_columns = [
            row["name"] for row in
            connection.execute("PRAGMA table_info(users)").fetchall()
        ]

        if "full_name" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN full_name TEXT"
            )

        if "email" not in user_columns:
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
                FOREIGN KEY (school_id) REFERENCES schools(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                school_id TEXT NOT NULL UNIQUE,
                roll_number TEXT NOT NULL,
                class_standard INTEGER NOT NULL
                    CHECK (class_standard BETWEEN 1 AND 8),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id),
                UNIQUE(class_standard, roll_number)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS teachers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                school_db_id INTEGER NOT NULL,
                class_standard INTEGER NOT NULL
                    CHECK (class_standard BETWEEN 1 AND 8),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (school_db_id) REFERENCES schools(id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_teachers_school_class
            ON teachers(school_db_id, class_standard)
        """)

        student_columns = [
            row["name"] for row in
            connection.execute("PRAGMA table_info(students)").fetchall()
        ]

        if "school_db_id" not in student_columns:
            connection.execute("""
                ALTER TABLE students
                ADD COLUMN school_db_id INTEGER
                REFERENCES schools(id)
            """)

        if "parent_name" not in student_columns:
            connection.execute("""
                ALTER TABLE students
                ADD COLUMN parent_name TEXT
            """)

        if "parent_mobile" not in student_columns:
            connection.execute("""
                ALTER TABLE students
                ADD COLUMN parent_mobile TEXT
            """)

        if "parent_email" not in student_columns:
            connection.execute("""
                ALTER TABLE students
                ADD COLUMN parent_email TEXT
            """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_students_school_class
            ON students(school_db_id, class_standard)
        """)

        # ATTENDANCE TABLE
        connection.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id INTEGER NOT NULL,
                teacher_id INTEGER NOT NULL,
                class_standard INTEGER NOT NULL
                    CHECK (class_standard BETWEEN 1 AND 8),
                attendance_date TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK (status IN ('Present', 'Absent')),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(student_id, attendance_date),
                FOREIGN KEY (student_id) REFERENCES users(id),
                FOREIGN KEY (teacher_id) REFERENCES users(id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_attendance_class_date
            ON attendance(class_standard, attendance_date)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS quizzes (
                class_standard INTEGER NOT NULL
                    CHECK (class_standard BETWEEN 1 AND 8),
                subject TEXT NOT NULL,
                questions TEXT NOT NULL,
                updated_by INTEGER NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (class_standard, subject),
                FOREIGN KEY (updated_by) REFERENCES users(id)
            )
        """)

        connection.commit()

    finally:
        connection.close()


if os.environ.get("VERCEL"):
    create_table()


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
    "student-profile.html",
    "student-progress.html",
    "student-quiz.html",
    "parent-login.html",
    "parent-dashboard.html",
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
    "teacher-activities.html",
    "teacher-videos.html",
    "school-login.html",
    "school-dashboard.html",
    "school-students.html",
    "school-teachers.html",
    "school-announcements.html",
    "school-classes.html",
    "svlp-admin-login.html",
    "svlp-admin-dashboard.html",
    "svlp-admin-schools.html",
    "svlp-admin-teachers.html"
}


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------


# --------------------------------------------------
# HOME PAGE
# --------------------------------------------------

@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


# --------------------------------------------------
# TEACHER DASHBOARD ALIAS
# --------------------------------------------------

@app.route("/teacher-dashboard")
def teacher_dashboard_alias():
    return redirect("/teacher-dashboard.html")



# --------------------------------------------------
# SERVE HTML PAGES
# --------------------------------------------------

@app.route("/<path:filename>")
def serve_page(filename):

    if filename not in allowed_pages:
        # Preserve root-level CSS, JS and image files if present.
        asset_path = BASE_DIR / filename
        if asset_path.is_file():
            return send_from_directory(BASE_DIR, filename)

        return jsonify({"error": "Page not found."}), 404

    if filename == "student-dashboard.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            return jsonify({"error": "Access denied."}), 403

    if filename == "student-profile.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            return jsonify({"error": "Access denied."}), 403

    if filename == "student-progress.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            session.clear()
            return redirect("/student-login.html")

    if filename == "student-quiz.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "student-login.html"
            )

        if session.get("role") != "student":
            session.clear()
            return redirect("/student-login.html")

    if filename == "parent-dashboard.html":

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "parent-login.html"
            )

        if session.get("role") != "parent":
            return jsonify({"error": "Access denied."}), 403

    teacher_pages = {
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
        "teacher-activities.html",
        "teacher-videos.html"
    }

    if filename in teacher_pages:

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "teacher-login.html"
            )

        if session.get("role") != "teacher":
            return jsonify({"error": "Access denied."}), 403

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
            return jsonify({"error": "Access denied."}), 403

    main_admin_pages = {
        "svlp-admin-dashboard.html",
        "svlp-admin-schools.html",
        "svlp-admin-teachers.html"
    }

    if filename in main_admin_pages:

        if not session.get("user_id"):
            return send_from_directory(
                BASE_DIR, "svlp-admin-login.html"
            )

        if session.get("role") != "svlp_admin":
            return jsonify({"error": "Access denied."}), 403
    page_path = TEMPLATES_DIR / filename

    if page_path.is_file():
        return send_from_directory(TEMPLATES_DIR, filename)

    root_page_path = BASE_DIR / filename

    if root_page_path.is_file():
        return send_from_directory(BASE_DIR, filename)

    return jsonify({"error": "Page not found."}), 404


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
# PARENT LOGIN
# --------------------------------------------------

@app.route("/parent-login", methods=["POST"])
def parent_login():

    data = request.get_json(silent=True) or {}
    student_username = data.get("student_username")
    parent_mobile = data.get("parent_mobile")

    if (
        not isinstance(student_username, str)
        or not isinstance(parent_mobile, str)
    ):
        return jsonify({
            "error": "Please enter the student username and parent mobile number."
        }), 400

    student_username = student_username.strip()
    mobile_digits = "".join(
        character for character in parent_mobile
        if character.isdigit()
    )

    if not student_username or not mobile_digits:
        return jsonify({
            "error": "Please enter the student username and parent mobile number."
        }), 400

    connection = get_db()

    try:
        student = connection.execute("""
            SELECT
                users.id,
                users.username,
                users.full_name,
                students.class_standard,
                students.roll_number,
                students.parent_name,
                students.parent_mobile,
                students.parent_email
            FROM students
            JOIN users ON users.id = students.user_id
            WHERE users.username = ? AND users.role = 'student'
        """, (student_username,)).fetchone()

    finally:
        connection.close()

    if student is None:
        return jsonify({
            "error": "Invalid student username or parent mobile number."
        }), 401

    registered_digits = "".join(
        character for character in student["parent_mobile"]
        if character.isdigit()
    )

    if not hmac.compare_digest(mobile_digits, registered_digits):
        return jsonify({
            "error": "Invalid student username or parent mobile number."
        }), 401

    session.clear()
    session["user_id"] = student["id"]
    session["parent_student_id"] = student["id"]
    session["username"] = student["username"]
    session["role"] = "parent"

    return jsonify({
        "message": "Parent login successful."
    }), 200


# --------------------------------------------------
# PARENT DETAILS
# --------------------------------------------------

@app.route("/api/parent/student", methods=["GET"])
@login_required("parent")
def parent_student_details():

    connection = get_db()

    try:
        student = connection.execute("""
            SELECT
                users.username,
                users.full_name,
                students.class_standard,
                students.roll_number,
                students.parent_name,
                students.parent_mobile,
                students.parent_email
            FROM students
            JOIN users ON users.id = students.user_id
            WHERE students.user_id = ?
        """, (session["parent_student_id"],)).fetchone()

    finally:
        connection.close()

    if student is None:
        return jsonify({
            "error": "Student details not found."
        }), 404

    return jsonify({
        "student": {
            "username": student["username"],
            "full_name": student["full_name"],
            "class_standard": student["class_standard"],
            "roll_number": student["roll_number"],
            "parent_name": student["parent_name"],
            "parent_mobile": student["parent_mobile"],
            "parent_email": student["parent_email"]
        }
    }), 200


# --------------------------------------------------
# PARENT STUDENT ATTENDANCE
# --------------------------------------------------

@app.route("/api/parent/attendance", methods=["GET"])
@login_required("parent")
def parent_student_attendance():

    connection = get_db()

    try:
        records = connection.execute("""
            SELECT
                attendance_date,
                status,
                class_standard
            FROM attendance
            WHERE student_id = ?
            ORDER BY attendance_date DESC
        """, (session.get("parent_student_id"),)).fetchall()

        attendance_records = [
            dict(record) for record in records
        ]
        present_count = sum(
            record["status"] == "Present"
            for record in attendance_records
        )
        absent_count = sum(
            record["status"] == "Absent"
            for record in attendance_records
        )
        total_count = len(attendance_records)

        return jsonify({
            "attendance": attendance_records,
            "summary": {
                "present": present_count,
                "absent": absent_count,
                "total": total_count,
                "percentage": round(
                    (present_count / total_count) * 100
                ) if total_count else 0
            }
        }), 200

    finally:
        connection.close()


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
                dict(school) for school in schools
            ]
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# SHARED TEACHER ACCOUNT CREATION
# --------------------------------------------------

def create_teacher(data, school_db_id):

    full_name = data.get("full_name")
    email = data.get("email")
    username = data.get("username")
    password = data.get("password")
    class_name = data.get("class_name")

    required_values = (
        full_name,
        email,
        username,
        password,
        class_name
    )

    if not all(
        isinstance(value, str)
        for value in required_values
    ):
        return jsonify({
            "error": "Please fill in all required teacher fields."
        }), 400

    full_name = full_name.strip()
    email = email.strip().lower()
    username = username.strip()

    try:
        class_standard = int(class_name)
    except (ValueError, TypeError):
        return jsonify({
            "error": "Select a class from 1 to 8."
        }), 400

    if not full_name or len(full_name) > 100:
        return jsonify({
            "error": "Enter a valid teacher name."
        }), 400

    if (
        not email
        or len(email) > 254
        or "@" not in email
        or "." not in email.split("@")[-1]
    ):
        return jsonify({
            "error": "Enter a valid email address."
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

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be between 1 and 8."
        }), 400

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    connection = get_db()

    try:
        with connection:
            school = connection.execute("""
                SELECT id, school_name, school_code
                FROM schools
                WHERE id = ? AND status = 'active'
            """, (school_db_id,)).fetchone()

            if school is None:
                return jsonify({
                    "error": "The selected school is not active."
                }), 403

            cursor = connection.execute("""
                INSERT INTO users
                (username, password_hash, role, full_name, email)
                VALUES (?, ?, 'teacher', ?, ?)
            """, (
                username,
                password_hash,
                full_name,
                email
            ))

            teacher_user_id = cursor.lastrowid

            connection.execute("""
                INSERT INTO teachers
                (user_id, school_db_id, class_standard)
                VALUES (?, ?, ?)
            """, (
                teacher_user_id,
                school_db_id,
                class_standard
            ))

        return jsonify({
            "message": "Teacher added successfully. Teacher login account created.",
            "teacher": {
                "user_id": teacher_user_id,
                "full_name": full_name,
                "email": email,
                "username": username,
                "school_db_id": school_db_id,
                "school_name": school["school_name"],
                "school_code": school["school_code"],
                "class_standard": class_standard,
                "class_name": class_standard
            }
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username or email already exists."
        }), 409

    finally:
        connection.close()


# --------------------------------------------------
# SVLP MAIN ADMIN: ADD TEACHER
# --------------------------------------------------

@app.route("/api/svlp/teachers", methods=["POST"])
@login_required("svlp_admin")
def svlp_add_teacher():

    data = request.get_json(silent=True) or {}
    school_db_id = data.get("school_id")

    try:
        school_db_id = int(school_db_id)
    except (ValueError, TypeError):
        return jsonify({
            "error": "Select a valid school."
        }), 400

    return create_teacher(data, school_db_id)


# --------------------------------------------------
# SVLP MAIN ADMIN: VIEW TEACHERS
# --------------------------------------------------

@app.route("/api/svlp/teachers", methods=["GET"])
@login_required("svlp_admin")
def svlp_get_teachers():

    school_value = request.args.get("school_id", "").strip()
    parameters = []
    school_filter = ""

    if school_value:
        try:
            school_db_id = int(school_value)
        except ValueError:
            return jsonify({
                "error": "School ID must be a number."
            }), 400

        school_filter = " AND teachers.school_db_id = ?"
        parameters.append(school_db_id)

    connection = get_db()

    try:
        teachers = connection.execute("""
            SELECT
                users.id AS user_id,
                users.full_name,
                users.email,
                users.username,
                teachers.id AS teacher_id,
                teachers.school_db_id,
                schools.school_name,
                schools.school_code,
                teachers.class_standard,
                teachers.class_standard AS class_name,
                teachers.created_at
            FROM teachers
            JOIN users ON users.id = teachers.user_id
            JOIN schools ON schools.id = teachers.school_db_id
            WHERE users.role = 'teacher'
        """ + school_filter + """
            ORDER BY schools.school_name, teachers.class_standard,
                     users.full_name
        """, parameters).fetchall()

        return jsonify({
            "teachers": [
                dict(teacher) for teacher in teachers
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
# SCHOOL ADMIN: ADD STUDENT
# --------------------------------------------------

@app.route("/api/school/students", methods=["POST"])
@login_required("school_admin")
def school_add_student():

    data = request.get_json(silent=True) or {}

    student_name = data.get("student_name")
    school_card_id = data.get("school_id")
    roll_number = data.get("roll_number")
    class_name = data.get("class_name")
    username = data.get("username")
    password = data.get("password")

    parent_name = data.get("parent_name")
    parent_mobile = data.get("parent_mobile")
    parent_email = data.get("parent_email", "")

    required_values = (
        student_name,
        school_card_id,
        roll_number,
        class_name,
        username,
        password,
        parent_name,
        parent_mobile
    )

    if not all(
        isinstance(value, str)
        for value in required_values
    ):
        return jsonify({
            "error": "Please fill in all required student and parent details."
        }), 400

    student_name = student_name.strip()
    school_card_id = school_card_id.strip()
    roll_number = roll_number.strip()
    username = username.strip()
    parent_name = parent_name.strip()
    parent_mobile = parent_mobile.strip()

    if not isinstance(parent_email, str):
        return jsonify({
            "error": "Enter a valid parent email."
        }), 400

    parent_email = parent_email.strip().lower()

    try:
        class_standard = int(class_name)
    except (ValueError, TypeError):
        return jsonify({
            "error": "Select a class from 1 to 8."
        }), 400

    if not student_name or len(student_name) > 100:
        return jsonify({
            "error": "Enter a valid student name."
        }), 400

    if not school_card_id or len(school_card_id) > 50:
        return jsonify({
            "error": "Enter a valid School ID Card Number."
        }), 400

    if not roll_number or len(roll_number) > 30:
        return jsonify({
            "error": "Enter a valid roll number."
        }), 400

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be between 1 and 8."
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

    if not parent_name or len(parent_name) > 100:
        return jsonify({
            "error": "Enter a valid parent name."
        }), 400

    mobile_digits = "".join(
        character for character in parent_mobile
        if character.isdigit()
    )

    if len(mobile_digits) < 7 or len(mobile_digits) > 15:
        return jsonify({
            "error": "Enter a valid parent mobile number."
        }), 400

    if parent_email and (
        len(parent_email) > 254
        or "@" not in parent_email
        or "." not in parent_email.split("@")[-1]
    ):
        return jsonify({
            "error": "Enter a valid parent email."
        }), 400

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    school_db_id = session.get("school_id")
    connection = get_db()

    try:
        with connection:

            school = connection.execute("""
                SELECT id
                FROM schools
                WHERE id = ? AND status = 'active'
            """, (school_db_id,)).fetchone()

            if school is None:
                return jsonify({
                    "error": "Your school account is not active."
                }), 403

            cursor = connection.execute("""
                INSERT INTO users
                (username, password_hash, role, full_name, email)
                VALUES (?, ?, 'student', ?, NULL)
            """, (
                username,
                password_hash,
                student_name
            ))

            student_user_id = cursor.lastrowid

            connection.execute("""
                INSERT INTO students (
                    user_id,
                    school_id,
                    roll_number,
                    class_standard,
                    school_db_id,
                    parent_name,
                    parent_mobile,
                    parent_email
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                student_user_id,
                school_card_id,
                roll_number,
                class_standard,
                school_db_id,
                parent_name,
                parent_mobile,
                parent_email or None
            ))

        return jsonify({
            "message": "Student added successfully. Student login account created.",
            "student": {
                "user_id": student_user_id,
                "student_name": student_name,
                "school_id": school_card_id,
                "roll_number": roll_number,
                "class_standard": class_standard,
                "class_name": class_standard,
                "username": username,
                "parent_name": parent_name,
                "parent_mobile": parent_mobile,
                "parent_email": parent_email
            }
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username, School ID, or class roll number already exists."
        }), 409

    finally:
        connection.close()


# --------------------------------------------------
# SCHOOL ADMIN: VIEW OWN SCHOOL STUDENTS
# --------------------------------------------------

@app.route("/api/school/students", methods=["GET"])
@login_required("school_admin")
def school_get_students():

    school_db_id = session.get("school_id")
    class_value = request.args.get("class", "").strip()

    connection = get_db()

    try:
        query = """
            SELECT
                users.id AS user_id,
                users.full_name AS student_name,
                users.username,
                students.school_id,
                students.roll_number,
                students.class_standard,
                students.class_standard AS class_name,
                students.parent_name,
                students.parent_mobile,
                students.parent_email
            FROM students
            JOIN users ON users.id = students.user_id
            WHERE users.role = 'student'
              AND students.school_db_id = ?
        """

        parameters = [school_db_id]

        if class_value:
            try:
                class_standard = int(class_value)
            except ValueError:
                return jsonify({
                    "error": "Class must be from 1 to 8."
                }), 400

            if class_standard < 1 or class_standard > 8:
                return jsonify({
                    "error": "Class must be from 1 to 8."
                }), 400

            query += " AND students.class_standard = ?"
            parameters.append(class_standard)

        query += """
            ORDER BY students.class_standard, students.roll_number
        """

        students = connection.execute(
            query, parameters
        ).fetchall()

        return jsonify({
            "students": [
                dict(student) for student in students
            ]
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# SCHOOL ADMIN: ADD TEACHER
# --------------------------------------------------

@app.route("/api/school/teachers", methods=["POST"])
@login_required("school_admin")
def school_add_teacher():

    return create_teacher(
        request.get_json(silent=True) or {},
        session.get("school_id")
    )


# --------------------------------------------------
# SCHOOL ADMIN: VIEW OWN SCHOOL TEACHERS
# --------------------------------------------------

@app.route("/api/school/teachers", methods=["GET"])
@login_required("school_admin")
def school_get_teachers():

    connection = get_db()

    try:
        teachers = connection.execute("""
            SELECT
                users.id AS user_id,
                users.full_name,
                users.email,
                users.username,
                teachers.id AS teacher_id,
                teachers.class_standard,
                teachers.class_standard AS class_name,
                teachers.created_at
            FROM teachers
            JOIN users ON users.id = teachers.user_id
            WHERE users.role = 'teacher'
              AND teachers.school_db_id = ?
            ORDER BY teachers.class_standard, users.full_name
        """, (session.get("school_id"),)).fetchall()

        return jsonify({
            "teachers": [
                dict(teacher) for teacher in teachers
            ]
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# TEACHER: ADD STUDENT
# --------------------------------------------------

@app.route("/api/teacher/students", methods=["POST"])
@login_required("teacher")
def teacher_add_student():

    data = request.get_json(silent=True) or {}

    full_name = data.get("full_name", data.get("name"))
    school_id = data.get("school_id", data.get("schoolId"))
    roll_number = data.get("roll_number", data.get("roll"))
    class_standard = data.get("class_standard", data.get("class"))
    username = data.get("username")
    password = data.get("password")

    if not all(isinstance(value, str) for value in (
        full_name, school_id, roll_number, username, password
    )):
        return jsonify({
            "error": "Please fill in all student details."
        }), 400

    full_name = full_name.strip()
    school_id = school_id.strip()
    roll_number = roll_number.strip()
    username = username.strip()

    try:
        class_standard = int(class_standard)
    except (TypeError, ValueError):
        return jsonify({
            "error": "Select a class from 1 to 8."
        }), 400

    if not full_name or len(full_name) > 100:
        return jsonify({
            "error": "Enter a valid student name."
        }), 400

    if not school_id or len(school_id) > 50:
        return jsonify({
            "error": "Enter a valid School ID number."
        }), 400

    if not roll_number or len(roll_number) > 30:
        return jsonify({
            "error": "Enter a valid roll number."
        }), 400

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be between 1 and 8."
        }), 400

    if not username or len(username) > 50:
        return jsonify({
            "error": "Username must contain 1 to 50 characters."
        }), 400

    if len(password) < 8 or len(password.encode("utf-8")) > 72:
        return jsonify({
            "error": "Password must be at least 8 characters."
        }), 400

    password_hash = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    connection = get_db()

    try:
        with connection:

            cursor = connection.execute("""
                INSERT INTO users
                (username, password_hash, role, full_name, email)
                VALUES (?, ?, 'student', ?, NULL)
            """, (username, password_hash, full_name))

            student_user_id = cursor.lastrowid

            connection.execute("""
                INSERT INTO students
                (user_id, school_id, roll_number, class_standard)
                VALUES (?, ?, ?, ?)
            """, (
                student_user_id,
                school_id,
                roll_number,
                class_standard
            ))

        return jsonify({
            "message": "Student account created successfully.",
            "student": {
                "user_id": student_user_id,
                "full_name": full_name,
                "school_id": school_id,
                "roll_number": roll_number,
                "class_standard": class_standard,
                "username": username
            }
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "Username, School ID, or class roll number already exists."
        }), 409

    finally:
        connection.close()


# --------------------------------------------------
# TEACHER: VIEW STUDENTS
# --------------------------------------------------

@app.route("/api/teacher/students", methods=["GET"])
@login_required("teacher")
def teacher_get_students():

    class_value = request.args.get("class", "").strip()

    connection = get_db()

    try:
        query = """
            SELECT
                users.id AS user_id,
                users.full_name,
                users.full_name AS student_name,
                users.username,
                students.school_id,
                students.roll_number,
                students.class_standard
            FROM students
            JOIN users ON users.id = students.user_id
            WHERE users.role = 'student'
        """

        parameters = []

        if class_value:
            try:
                class_standard = int(class_value)
            except ValueError:
                return jsonify({
                    "error": "Class must be from 1 to 8."
                }), 400

            if class_standard < 1 or class_standard > 8:
                return jsonify({
                    "error": "Class must be from 1 to 8."
                }), 400

            query += " AND students.class_standard = ?"
            parameters.append(class_standard)

        query += """
            ORDER BY students.class_standard, students.roll_number
        """

        students = connection.execute(
            query, parameters
        ).fetchall()

        return jsonify({
            "students": [
                dict(student) for student in students
            ]
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# TEACHER: GET ATTENDANCE
# --------------------------------------------------

@app.route("/api/teacher/attendance", methods=["GET"])
@login_required("teacher")
def get_attendance():

    class_value = request.args.get("class", "").strip()
    attendance_date = request.args.get("date", "").strip()

    try:
        class_standard = int(class_value)
    except (TypeError, ValueError):
        return jsonify({
            "error": "Select a valid class."
        }), 400

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be from 1 to 8."
        }), 400

    try:
        datetime.strptime(attendance_date, "%Y-%m-%d")
    except (TypeError, ValueError):
        return jsonify({
            "error": "Select a valid date."
        }), 400

    connection = get_db()

    try:
        records = connection.execute("""
            SELECT
                student_id,
                status,
                attendance_date
            FROM attendance
            WHERE class_standard = ?
              AND attendance_date = ?
        """, (class_standard, attendance_date)).fetchall()

        attendance_records = [
            dict(record) for record in records
        ]

        return jsonify({
            "attendance": attendance_records,
            "records": attendance_records
        }), 200

    finally:
        connection.close()


# --------------------------------------------------
# TEACHER: SAVE ATTENDANCE
# --------------------------------------------------

@app.route("/api/teacher/attendance", methods=["POST"])
@login_required("teacher")
def save_attendance():

    data = request.get_json(silent=True) or {}

    try:
        class_standard = int(data.get("class_standard"))
    except (TypeError, ValueError):
        return jsonify({
            "error": "Select a valid class."
        }), 400

    attendance_date = data.get("attendance_date")
    records = data.get("records")

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be from 1 to 8."
        }), 400

    try:
        datetime.strptime(attendance_date, "%Y-%m-%d")
    except (TypeError, ValueError):
        return jsonify({
            "error": "Select a valid date."
        }), 400

    if not isinstance(records, list) or not records:
        return jsonify({
            "error": "No attendance records received."
        }), 400

    teacher_id = session.get("user_id")
    connection = get_db()

    try:
        with connection:

            for record in records:

                if not isinstance(record, dict):
                    return jsonify({
                        "error": "Invalid attendance record."
                    }), 400

                student_id = record.get(
                    "student_id",
                    record.get("user_id")
                )

                status = record.get("status")

                try:
                    student_id = int(student_id)
                except (TypeError, ValueError):
                    return jsonify({
                        "error": "Invalid student ID."
                    }), 400

                if status not in ("Present", "Absent"):
                    return jsonify({
                        "error": "Invalid attendance status."
                    }), 400

                student = connection.execute("""
                    SELECT user_id
                    FROM students
                    WHERE user_id = ?
                      AND class_standard = ?
                """, (student_id, class_standard)).fetchone()

                if student is None:
                    return jsonify({
                        "error": "Student not found in selected class."
                    }), 400

                connection.execute("""
                    INSERT INTO attendance (
                        student_id,
                        teacher_id,
                        class_standard,
                        attendance_date,
                        status
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(student_id, attendance_date)
                    DO UPDATE SET
                        teacher_id = excluded.teacher_id,
                        class_standard = excluded.class_standard,
                        status = excluded.status
                """, (
                    student_id,
                    teacher_id,
                    class_standard,
                    attendance_date,
                    status
                ))

        return jsonify({
            "message": "Attendance saved successfully.",
            "saved_count": len(records)
        }), 200

    except sqlite3.Error:
        return jsonify({
            "error": "Unable to save attendance."
        }), 500

    finally:
        connection.close()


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

@app.route("/api/quizzes", methods=["GET", "PUT"])
@login_required()
def quizzes():
    class_value = request.args.get("class")
    subject = request.args.get("subject", "").strip()

    try:
        class_standard = int(class_value)
    except (TypeError, ValueError):
        return jsonify({"error": "A valid class is required."}), 400

    if class_standard < 1 or class_standard > 8 or not subject:
        return jsonify({"error": "A valid class and subject are required."}), 400

    connection = get_db()

    try:
        role = session.get("role")
        if role == "teacher":
            profile = connection.execute("""
                SELECT class_standard
                FROM teachers
                WHERE user_id = ?
            """, (session.get("user_id"),)).fetchone()
        elif role == "student":
            profile = connection.execute("""
                SELECT class_standard
                FROM students
                WHERE user_id = ?
            """, (session.get("user_id"),)).fetchone()
        else:
            return jsonify({"error": "Access denied."}), 403

        if profile is None or profile["class_standard"] != class_standard:
            return jsonify({"error": "This class is not assigned to your account."}), 403

        if request.method == "GET":
            quiz = connection.execute("""
                SELECT questions
                FROM quizzes
                WHERE class_standard = ? AND subject = ?
            """, (class_standard, subject)).fetchone()

            if quiz is None:
                return jsonify({"error": "No quiz has been saved."}), 404

            return jsonify({"questions": json.loads(quiz["questions"])}), 200

        if role != "teacher":
            return jsonify({"error": "Access denied."}), 403

        data = request.get_json(silent=True) or {}
        questions = data.get("questions")

        if (
            not isinstance(questions, list)
            or not questions
            or any(not isinstance(question, dict) for question in questions)
        ):
            return jsonify({"error": "At least one valid question is required."}), 400

        connection.execute("""
            INSERT INTO quizzes (
                class_standard, subject, questions, updated_by
            )
            VALUES (?, ?, ?, ?)
            ON CONFLICT(class_standard, subject) DO UPDATE SET
                questions = excluded.questions,
                updated_by = excluded.updated_by,
                updated_at = CURRENT_TIMESTAMP
        """, (
            class_standard,
            subject,
            json.dumps(questions),
            session.get("user_id")
        ))
        connection.commit()

        return jsonify({"message": "Quiz saved successfully."}), 200

    finally:
        connection.close()


@app.route("/api/student/me", methods=["GET"])
@login_required("student")
def student_me():

    connection = get_db()

    try:
        student = connection.execute("""
            SELECT
                users.id AS user_id,
                users.username,
                users.role,
                users.full_name,
                users.email,
                students.id AS student_profile_id,
                students.school_db_id,
                students.school_id,
                students.roll_number,
                students.class_standard,
                students.parent_name,
                students.parent_mobile,
                students.parent_email,
                schools.school_name,
                schools.school_code
            FROM users
            LEFT JOIN students ON students.user_id = users.id
            LEFT JOIN schools ON schools.id = students.school_db_id
            WHERE users.id = ?
              AND users.role = 'student'
        """, (session.get("user_id"),)).fetchone()

        if student is None:
            return jsonify({
                "error": "Student profile was not found."
            }), 404

        profile = dict(student)
        profile["profile_complete"] = (
            profile["student_profile_id"] is not None
        )
        profile["full_name"] = (
            profile["full_name"] or profile["username"]
        )

        return jsonify(profile), 200

    finally:
        connection.close()


# --------------------------------------------------
# UPDATE CURRENT STUDENT PROFILE
# --------------------------------------------------

@app.route("/api/student/me", methods=["PATCH"])
@login_required("student")
def update_student_profile():

    data = request.get_json(silent=True) or {}
    username = data.get("username")
    full_name = data.get("full_name")
    email = data.get("email")
    school_name = data.get("school_name")
    school_code = data.get("school_code")
    school_id = data.get("school_id")
    roll_number = data.get("roll_number")
    class_standard = data.get("class_standard")
    parent_name = data.get("parent_name")
    parent_mobile = data.get("parent_mobile")
    parent_email = data.get("parent_email", "")

    if not all(
        isinstance(value, str)
        for value in (
            username,
            full_name,
            email,
            school_name,
            school_code,
            school_id,
            roll_number,
            class_standard,
            parent_name,
            parent_mobile,
            parent_email
        )
    ):
        return jsonify({
            "error": "Please fill in every profile field."
        }), 400

    username = username.strip()
    full_name = full_name.strip()
    email = email.strip().lower()
    school_name = school_name.strip()
    school_code = school_code.strip().upper()
    school_id = school_id.strip()
    roll_number = roll_number.strip()
    parent_name = parent_name.strip()
    parent_mobile = parent_mobile.strip()
    parent_email = parent_email.strip().lower()

    try:
        class_standard = int(class_standard)
    except (TypeError, ValueError):
        return jsonify({
            "error": "Class must be from 1 to 8."
        }), 400

    if not username or len(username) > 50:
        return jsonify({
            "error": "Username must contain 1 to 50 characters."
        }), 400

    if not full_name or len(full_name) > 100:
        return jsonify({
            "error": "Enter a valid student name."
        }), 400

    if (
        not email
        or len(email) > 254
        or "@" not in email
        or "." not in email.split("@")[-1]
    ):
        return jsonify({
            "error": "Enter a valid email address."
        }), 400

    if (
        not school_name
        or len(school_name) > 150
        or not school_code
        or len(school_code) > 30
    ):
        return jsonify({
            "error": "Enter a valid school name and code."
        }), 400

    if not school_id or len(school_id) > 50:
        return jsonify({
            "error": "Enter a valid school ID."
        }), 400

    if not roll_number or len(roll_number) > 30:
        return jsonify({
            "error": "Enter a valid roll number."
        }), 400

    if class_standard < 1 or class_standard > 8:
        return jsonify({
            "error": "Class must be from 1 to 8."
        }), 400

    if not parent_name or len(parent_name) > 100:
        return jsonify({
            "error": "Enter a valid parent or guardian name."
        }), 400

    mobile_digits = "".join(
        character for character in parent_mobile
        if character.isdigit()
    )

    if len(mobile_digits) < 7 or len(mobile_digits) > 15:
        return jsonify({
            "error": "Enter a valid parent mobile number."
        }), 400

    if parent_email and (
        len(parent_email) > 254
        or "@" not in parent_email
        or "." not in parent_email.split("@")[-1]
    ):
        return jsonify({
            "error": "Enter a valid parent email."
        }), 400

    connection = get_db()

    try:
        with connection:
            school = connection.execute("""
                SELECT id, school_name
                FROM schools
                WHERE school_code = ? AND status = 'active'
            """, (school_code,)).fetchone()

            if school is None:
                return jsonify({
                    "error": "The entered school code is not active."
                }), 400

            student_profile = connection.execute("""
                SELECT id
                FROM students
                WHERE user_id = ?
            """, (session.get("user_id"),)).fetchone()

            cursor = connection.execute("""
                UPDATE users
                SET username = ?, full_name = ?, email = ?
                WHERE id = ? AND role = 'student'
            """, (
                username,
                full_name,
                email,
                session.get("user_id")
            ))

            if cursor.rowcount == 0:
                return jsonify({
                    "error": "Student profile was not found."
                }), 404

            session["username"] = username

            if student_profile is not None:
                connection.execute("""
                    UPDATE students
                    SET
                        school_id = ?,
                        roll_number = ?,
                        class_standard = ?,
                        school_db_id = ?,
                        parent_name = ?,
                        parent_mobile = ?,
                        parent_email = ?
                    WHERE user_id = ?
                """, (
                    school_id,
                    roll_number,
                    class_standard,
                    school["id"],
                    parent_name,
                    parent_mobile,
                    parent_email or None,
                    session.get("user_id")
                ))
            else:
                connection.execute("""
                    INSERT INTO students (
                        user_id,
                        school_id,
                        roll_number,
                        class_standard,
                        school_db_id,
                        parent_name,
                        parent_mobile,
                        parent_email
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    session.get("user_id"),
                    school_id,
                    roll_number,
                    class_standard,
                    school["id"],
                    parent_name,
                    parent_mobile,
                    parent_email or None
                ))

        return jsonify({
            "message": "Profile updated successfully.",
            "profile": {
                "username": username,
                "full_name": full_name,
                "email": email,
                "school_name": school["school_name"],
                "school_code": school_code,
                "school_id": school_id,
                "roll_number": roll_number,
                "class_standard": class_standard,
                "parent_name": parent_name,
                "parent_mobile": parent_mobile,
                "parent_email": parent_email
            }
        }), 200

    except sqlite3.IntegrityError:
        return jsonify({
            "error": (
                "Username, email, school ID, or class roll number "
                "already exists."
            )
        }), 409

    finally:
        connection.close()


# --------------------------------------------------
# CURRENT STUDENT ATTENDANCE
# --------------------------------------------------

@app.route("/api/student/attendance", methods=["GET"])
@login_required("student")
def student_attendance():

    connection = get_db()

    try:
        records = connection.execute("""
            SELECT
                attendance_date,
                status,
                class_standard
            FROM attendance
            WHERE student_id = ?
            ORDER BY attendance_date DESC
        """, (session.get("user_id"),)).fetchall()

        attendance_records = [
            dict(record) for record in records
        ]
        present_count = sum(
            record["status"] == "Present"
            for record in attendance_records
        )
        absent_count = sum(
            record["status"] == "Absent"
            for record in attendance_records
        )
        total_count = len(attendance_records)

        return jsonify({
            "attendance": attendance_records,
            "summary": {
                "present": present_count,
                "absent": absent_count,
                "total": total_count,
                "percentage": round(
                    (present_count / total_count) * 100
                ) if total_count else 0
            }
        }), 200

    finally:
        connection.close()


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
# API ERROR RESPONSES
# --------------------------------------------------

@app.errorhandler(404)
def not_found(error):

    if request.path.startswith("/api/"):
        return jsonify({
            "error": "API endpoint not found."
        }), 404

    return jsonify({
        "error": "Page not found."
    }), 404


@app.errorhandler(500)
def internal_error(error):

    if request.path.startswith("/api/"):
        return jsonify({
            "error": "Internal server error. Please check the server terminal."
        }), 500

    return "Internal server error.", 500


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
