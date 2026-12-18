
import sqlite3
from functools import wraps

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "secure_identity_development_key_2026"

DATABASE = "identity.db"

# ---------------- DATABASE ----------------

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def setup_database():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user'
        )
    """)

    columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "role" not in columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'"
        )

    columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(users)").fetchall()
    ]

    if "password_hash" in columns:
        password_column = "password_hash"
    elif "password" in columns:
        password_column = "password"
    else:
        conn.execute(
            "ALTER TABLE users ADD COLUMN password_hash TEXT"
        )
        password_column = "password_hash"

    conn.commit()
    conn.close()
    return password_column

PASSWORD_COLUMN = setup_database()

# ---------------- USER HELPERS ----------------

def get_current_user():
    user_id = session.get("user_id")

    if not user_id:
        return None

    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()

    return user

# ---------------- LOGIN PROTECTION ----------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please login first.")
            return redirect(url_for("login"))

        user = get_current_user()

        if not user:
            session.clear()
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper

def admin_required(function):
    @wraps(function)
    @login_required
    def wrapper(*args, **kwargs):
        user = get_current_user()

        if not user or user["role"] != "admin":
            return "Access Denied: Admin Only", 403

        return function(*args, **kwargs)

    return wrapper

# ---------------- HOME ----------------

@app.route("/")
def home():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))

# ---------------- REGISTER ----------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please enter username and password.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        conn = get_db()

        try:
            conn.execute(
                f"""
                INSERT INTO users (username, {PASSWORD_COLUMN}, role)
                VALUES (?, ?, 'user')
                """,
                (username, hashed_password)
            )
            conn.commit()

        except sqlite3.IntegrityError:
            flash("Username already exists.")
            conn.close()
            return redirect(url_for("register"))

        conn.close()

        flash("Registration successful! Please login.")
        return redirect(url_for("login"))

    return render_template("register.html")

# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        conn.close()

        if user:
            stored_password = user[PASSWORD_COLUMN]

            try:
                valid_password = check_password_hash(
                    stored_password, password
                )
            except (ValueError, TypeError):
                valid_password = stored_password == password

            if valid_password:
                session.clear()
                session["user_id"] = user["id"]

                return redirect(url_for("dashboard"))

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return render_template("login.html")

# ---------------- DASHBOARD ----------------

@app.route("/dashboard")
@login_required
def dashboard():

    user = get_current_user()

    return render_template(
        "dashboard.html",
        user=user,
        username=user["username"],
        user_id=user["id"],
        role=user["role"]
    )

# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin")
@admin_required
def admin():

    conn = get_db()

    users = conn.execute(
        "SELECT id, username, role FROM users ORDER BY id"
    ).fetchall()

    conn.close()

    user_rows = ""

    for item in users:
        user_rows += f"""
        <tr>
            <td>{item['id']}</td>
            <td>{item['username']}</td>
            <td>{item['role']}</td>
        </tr>
        """

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Admin User Management</title>
        <style>
            body {{
                font-family: Arial;
                background: #172033;
                padding: 40px;
                text-align: center;
            }}
            .container {{
                background: white;
                padding: 30px;
                border-radius: 15px;
                max-width: 750px;
                margin: auto;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                margin-top: 25px;
            }}
            th, td {{
                padding: 14px;
                border: 1px solid #ddd;
            }}
            th {{ background: #26364d; color: white; }}
            a {{ display: inline-block; margin-top: 25px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Admin User Management</h1>
            <table>
                <tr>
                    <th>User ID</th>
                    <th>Username</th>
                    <th>Role</th>
                </tr>
                {user_rows}
            </table>
            <a href="/dashboard">Back to Dashboard</a>
            <br>
            <a href="/logout">Logout</a>
        </div>
    </body>
    </html>
    """

# ---------------- LOGOUT ----------------

@app.route("/logout")
@login_required
def logout():

    session.clear()
    flash("Logged out successfully!")

    return redirect(url_for("login"))

# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(debug=True, port=5002)