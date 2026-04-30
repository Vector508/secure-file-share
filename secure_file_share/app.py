from flask import Flask, render_template, request, redirect, url_for, session, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
import os, sqlite3
from datetime import datetime
from Crypto.PublicKey import RSA

app = Flask(__name__)
app.secret_key = 'your-secret-key'
UPLOAD_FOLDER = 'uploaded_files'
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# ---------- Database functions ----------
def get_db():
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash TEXT, role TEXT DEFAULT "user")')
    cur.execute('CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, filename TEXT, encrypted_key TEXT, upload_time TEXT)')
    cur.execute('CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT, filename TEXT, timestamp TEXT)')
    conn.commit()
    conn.close()

# ---------- RSA key generation ----------
key_path = 'server_private.pem'
if not os.path.exists(key_path):
    key = RSA.generate(2048)
    with open(key_path, 'wb') as f: f.write(key.export_key())
    with open('server_public.pem', 'wb') as f: f.write(key.publickey().export_key())

# ---------- Routes ----------
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        password_hash = generate_password_hash(password)
        conn = get_db()
        cur = conn.cursor()
        cur.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, password_hash))
        conn.commit(); conn.close()
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (username,))
        user = cur.fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'], session['username'], session['role'] = user['id'], user['username'], user['role']
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session: return redirect(url_for('login'))
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM files WHERE user_id=?", (session['user_id'],))
    files = cur.fetchall()
    conn.close()
    return render_template('dashboard.html', files=files, username=session['username'])

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files: return "No file"
    file = request.files['file']
    enc_key = request.form['encrypted_key']
    filename = file.filename
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    conn = get_db(); cur = conn.cursor()
    cur.execute("INSERT INTO files (user_id, filename, encrypted_key, upload_time) VALUES (?, ?, ?, ?)",
                (session['user_id'], filename, enc_key, datetime.now().isoformat()))
    cur.execute("INSERT INTO audit_log (user_id, action, filename, timestamp) VALUES (?, ?, ?, ?)",
                (session['user_id'], 'upload', filename, datetime.now().isoformat()))
    conn.commit(); conn.close()
    return redirect(url_for('dashboard'))

@app.route('/download/<filename>')
def download(filename):
    conn = get_db(); cur = conn.cursor()
    cur.execute("INSERT INTO audit_log (user_id, action, filename, timestamp) VALUES (?, ?, ?, ?)",
                (session['user_id'], 'download', filename, datetime.now().isoformat()))
    conn.commit(); conn.close()
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)

@app.route('/server_public.pem')
def server_key():
    return send_from_directory('.', 'server_public.pem')

if __name__ == '__main__':
    if not os.path.exists(UPLOAD_FOLDER): os.makedirs(UPLOAD_FOLDER)
    init_db()
    app.run(host='0.0.0.0', port=5000)
