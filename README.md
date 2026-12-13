# #083 — Flask Authentication (Intermediate)

The classic Flask register, then login, then protected page flow, simulated in the browser, with the real Flask version below.

## Simulation notice
`index.html` contains **no server**. It mimics Flask-Login's flow in JavaScript for offline study: accounts and the session live in this browser's `localStorage`, and the "protected page" is gated by a session token. Passwords are **never stored in plaintext** — each account stores a random 16-byte salt and `SHA-256(salt:password)` computed with WebCrypto. Nothing leaves the device.

> Teaching note: plain salted SHA-256 is fast, which makes it weak against brute force. Real apps use a slow password hash (bcrypt / scrypt / Argon2) — Werkzeug's `generate_password_hash` below does exactly that. The simulation uses SHA-256 because that is what WebCrypto offers.

## Features (simulation)
- Register with validation (username rules, 8+ char password with letter + number, confirmation match, duplicate check).
- Login with a generic "Invalid username or password" error (does not reveal whether the account exists) and constant-time-ish hash comparison.
- Session token with 4-hour expiry; logout destroys it; expired/invalid sessions are cleaned up.
- Protected dashboard shown only when logged in; delete-account removes the record.
- "What is actually stored" inspector showing salt + hash per account — proof there is no plaintext.

## How to run
Open `index.html` in any modern browser (`file://` works; WebCrypto needs a secure context, which `file://` and `https://` provide). No build step or internet needed.

## Tech
Single self-contained HTML file, inline CSS + vanilla JavaScript, WebCrypto SHA-256. No CDN, external assets or APIs.

## The equivalent real Flask app
Install: `pip install flask flask-login flask-sqlalchemy` — save as `app.py`, run `python app.py`, open http://127.0.0.1:5000

```python
import os
from flask import Flask, redirect, render_template_string, request, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import (LoginManager, UserMixin, login_user,
                         logout_user, login_required, current_user)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-me")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///users.db"
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(24), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

PAGE = """
<h1>{{ title }}</h1>
{% for m in get_flashed_messages() %}<p>{{ m }}</p>{% endfor %}
{{ body|safe }}
"""
FORM = """
<form method="post">
  <label>Username <input name="username" required></label><br>
  <label>Password <input name="password" type="password" required></label><br>
  <button type="submit">{{ action }}</button>
</form>
"""

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if len(password) < 8:
            flash("Password needs at least 8 characters.")
        elif User.query.filter_by(username=username).first():
            flash("That username is taken.")
        else:
            user = User(username=username,
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            flash("Account created — now log in.")
            return redirect(url_for("login"))
    return render_template_string(PAGE, title="Register",
                                  body=FORM.replace("{{ action }}", "Create account"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = User.query.filter_by(
            username=request.form["username"].strip()).first()
        if user and check_password_hash(user.password_hash,
                                        request.form["password"]):
            login_user(user)
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")  # generic on purpose
    return render_template_string(PAGE, title="Log in",
                                  body=FORM.replace("{{ action }}", "Log in"))

@app.route("/dashboard")
@login_required
def dashboard():
    body = f"<p>Logged in as {current_user.username}</p>" \
           '<a href="/logout">Log out</a>'
    return render_template_string(PAGE, title="Protected page", body=body)

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
```

Differences from the simulation: the real app hashes with Werkzeug's slow scrypt-based hasher, stores users in SQLite, keeps the session in a signed cookie, and enforces `@login_required` on the server — where it cannot be bypassed by editing browser storage.

## Honest limits
- The simulation's "protection" is cosmetic: anyone with the browser can read/edit `localStorage`. It teaches the flow, not security.
- Salted SHA-256 is not a production password hash (see teaching note above).
- No password reset, email verification, rate limiting or CSRF handling in either version — a production app needs all of them.

Built by MITHAIGHAR TOUFIQ
