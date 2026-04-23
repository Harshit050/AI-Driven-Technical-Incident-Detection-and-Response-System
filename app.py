from flask import Flask, render_template, request, redirect, session
import sqlite3
import bcrypt
from datetime import datetime
import os
import csv

app = Flask(__name__)
app.secret_key = "my_secret_key_123"
app.config['UPLOAD_FOLDER'] = 'uploads'


def get_db():
    db_path = os.path.join(os.path.dirname(__file__), "database.db")
    return sqlite3.connect(db_path)

def create_tables():

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password BLOB
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        description TEXT,
        predicted_type TEXT,
        severity TEXT,
        recommendation TEXT
    )
    """)

    # Existing reports table me status column add karne ke liye
    cursor.execute("PRAGMA table_info(reports)")
    columns = [col[1] for col in cursor.fetchall()]
    if "status" not in columns:
        cursor.execute("ALTER TABLE reports ADD COLUMN status TEXT DEFAULT 'New'")

    cursor.execute("PRAGMA table_info(users)")
    user_columns = [col[1] for col in cursor.fetchall()]
    if "is_locked" not in user_columns:
        cursor.execute("ALTER TABLE users ADD COLUMN is_locked INTEGER DEFAULT 0")
    
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        status TEXT,
        time TEXT
    )
    """)

    conn.commit()
    conn.close()
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])


def analyze_incident(description):
    text = description.lower()

    if "failed login" in text or "multiple failed login" in text or "brute force" in text:
        return "Brute Force Attack", "High", "Lock account temporarily and block suspicious IP"

    elif "sql" in text or "injection" in text or "database query" in text:
        return "SQL Injection Attempt", "High", "Use parameterized queries and validate inputs"

    elif "malware" in text or "suspicious file" in text or "memory execution" in text:
        return "Malware Suspicious Activity", "Critical", "Isolate host system and scan immediately"

    elif "server down" in text or "service unavailable" in text or "outage" in text:
        return "Service Outage", "High", "Restart service and inspect server logs"

    elif "cpu" in text or "memory usage" in text or "overload" in text:
        return "Server Overload", "Medium", "Scale resources and monitor system performance"

    elif "database failure" in text or "db crash" in text or "connection lost" in text:
        return "Database Failure", "Critical", "Restore database service and verify backup"

    elif "unauthorized access" in text or "admin access" in text or "without permission" in text:
        return "Unauthorized Access", "High", "Review logs and revoke suspicious sessions"

    elif "phishing" in text or "fake login" in text or "fake email" in text:
        return "Phishing Attempt", "Medium", "Warn users and block malicious source"

    elif "anomaly" in text or "unusual log" in text or "strange activity" in text:
        return "Log Anomaly", "Medium", "Inspect logs and correlate with recent events"

    else:
        return "General Technical Incident", "Low", "Monitor the incident and investigate further"


create_tables()


@app.route('/')
def home():
    if 'username' in session:
        return redirect('/dashboard')
    return redirect('/login')


@app.route('/register', methods=['GET', 'POST'])
def register():
    message = ""

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        if username == "" or password == "":
            message = "All fields are required."
            return render_template('register.html', message=message)

        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        try:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed_pw)
            )
            conn.commit()
            conn.close()
            return redirect('/login')
        except sqlite3.IntegrityError:
            message = "Username already exists."

    return render_template('register.html', message=message)


@app.route('/login', methods=['GET', 'POST'])
def login():
    message = ""

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password'].strip()

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()

        if user:
            # user[3] = is_locked
            if len(user) > 3 and user[3] == 1:
                conn.close()
                message = "Account temporarily locked due to multiple failed login attempts."
                return render_template('login.html', message=message)

        if user and bcrypt.checkpw(password.encode('utf-8'), user[2]):
            cursor.execute(
                "INSERT INTO login_attempts (username, status, time) VALUES (?, ?, ?)",
                (username, "Success", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            )
            conn.commit()
            conn.close()

            session['username'] = username
            return redirect('/dashboard')
        else:
            cursor.execute(
                "INSERT INTO login_attempts (username, status, time) VALUES (?, ?, ?)",
                (username, "Failed", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            )

            cursor.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND status = 'Failed'",
                (username,)
            )
            failed_count = cursor.fetchone()[0]

            if failed_count >= 3:
                cursor.execute(
                    "UPDATE users SET is_locked = 1 WHERE username = ?",
                    (username,)
                )
                message = "Account temporarily locked due to multiple failed login attempts."
            else:
                message = "Invalid Credentials"

            conn.commit()
            conn.close()

    return render_template('login.html', message=message)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect('/login')

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, description, predicted_type, severity, recommendation, status FROM reports WHERE username = ? ORDER BY id DESC",
        (session['username'],)
    )
    reports = cursor.fetchall()

    cursor.execute(
        "SELECT username, status, time FROM login_attempts ORDER BY id DESC LIMIT 5"
    )
    attempts = cursor.fetchall()

    cursor.execute(
        "SELECT COUNT(*) FROM reports WHERE username = ?",
        (session['username'],)
    )
    total_reports = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM reports WHERE username = ? AND severity = 'High'",
        (session['username'],)
    )
    high_reports = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM reports WHERE username = ? AND severity = 'Critical'",
        (session['username'],)
    )
    critical_reports = cursor.fetchone()[0]

    cursor.execute(
        "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND status = 'Failed'",
        (session['username'],)
    )
    failed_logins = cursor.fetchone()[0]

    conn.close()

    return render_template(
        'dashboard.html',
        username=session['username'],
        reports=reports,
        attempts=attempts,
        total_reports=total_reports,
        high_reports=high_reports,
        critical_reports=critical_reports,
        failed_logins=failed_logins
    )


@app.route('/report', methods=['GET', 'POST'])
def report():
    if 'username' not in session:
        return redirect('/login')

    result = None

    if request.method == 'POST':
        description = request.form['description'].strip()

        predicted_type, severity, recommendation = analyze_incident(description)

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO reports (username, description, predicted_type, severity, recommendation, status) VALUES (?, ?, ?, ?, ?, ?)",
            (session['username'], description, predicted_type, severity, recommendation, "New")
        )
        conn.commit()
        conn.close()

        result = {
            "description": description,
            "predicted_type": predicted_type,
            "severity": severity,
            "recommendation": recommendation
        }

    return render_template('report.html', result=result)


@app.route('/admin')
def admin():
    if 'username' not in session:
        return redirect('/login')

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, username, description, predicted_type, severity, recommendation, status FROM reports ORDER BY id DESC"
    )
    all_reports = cursor.fetchall()

    cursor.execute(
        "SELECT username, is_locked FROM users ORDER BY id DESC"
    )
    all_users = cursor.fetchall()

    conn.close()

    return render_template('admin.html', all_reports=all_reports, all_users=all_users)
@app.route('/update_status/<int:report_id>', methods=['POST'])
def update_status(report_id):
    if 'username' not in session:
        return redirect('/login')

    new_status = request.form['status']

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE reports SET status = ? WHERE id = ?",
        (new_status, report_id)
    )
    conn.commit()
    conn.close()

    return redirect('/admin')


@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect('/login')


if __name__ == '__main__':
    app.run(debug=True)

@app.route('/unlock_user/<username>', methods=['POST'])
def unlock_user(username):
    if 'username' not in session:
        return redirect('/login')

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("UPDATE users SET is_locked = 0 WHERE username = ?", (username,))
    cursor.execute("DELETE FROM login_attempts WHERE username = ? AND status = 'Failed'", (username,))

    conn.commit()
    conn.close()

    return redirect('/admin')

@app.route('/upload_dataset', methods=['GET', 'POST'])
def upload_dataset():
    if 'username' not in session:
        return redirect('/login')

    message = ""

    if request.method == 'POST':
        if 'file' not in request.files:
            message = "No file selected."
            return render_template('upload_dataset.html', message=message)

        file = request.files['file']

        if file.filename == '':
            message = "Please choose a CSV file."
            return render_template('upload_dataset.html', message=message)

        if not file.filename.endswith('.csv'):
            message = "Only CSV files are allowed."
            return render_template('upload_dataset.html', message=message)

        filepath = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
        file.save(filepath)

        conn = get_db()
        cursor = conn.cursor()

        with open(filepath, 'r', encoding='utf-8') as csv_file:
            reader = csv.DictReader(csv_file)

            for row in reader:
                description = row['description'].strip()

                predicted_type, severity, recommendation = analyze_incident(description)

                cursor.execute(
                    "INSERT INTO reports (username, description, predicted_type, severity, recommendation, status) VALUES (?, ?, ?, ?, ?, ?)",
                    (session['username'], description, predicted_type, severity, recommendation, "New")
                )

        conn.commit()
        conn.close()

        message = "Dataset uploaded and analyzed successfully."

    return render_template('upload_dataset.html', message=message)