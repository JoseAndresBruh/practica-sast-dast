"""Aplicacion Flask vulnerable intencional para laboratorio SonarQube y OWASP ZAP."""
import sqlite3
from flask import Flask, request
import config

import utils.transport
import utils.session
app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY

DB_PATH = "lab_seguridad.db"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "username TEXT NOT NULL, "
        "password TEXT NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS comentarios ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "texto TEXT NOT NULL)"
    )
    cur.execute("DELETE FROM users")
    cur.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        ("admin", config.DB_PASSWORD),
    )
    cur.execute(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        ("jayesh", "clave123"),
    )
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return """
    <html><body>
      <h1>Laboratorio SAST y DAST</h1>
      <ul>
        <li><a href="/login">Caso 1: Login (SQL Injection)</a></li>
        <li><a href="/edad?edad=20">Caso 2: Edad (Stack Trace)</a></li>
        <li><a href="/quejas">Caso 4: Quejas y Sugerencias (XSS)</a></li>
      </ul>
    </body></html>
    """


@app.route("/login", methods=["GET", "POST"])
def login():
    mensaje = ""
    if request.method == "POST":
        usuario = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        # Caso 1: Inyeccion SQL por concatenacion directa
        query = (
            "SELECT id, username FROM users WHERE username = '"
            + usuario
            + "' AND password = '"
            + password
            + "'"
        )
        cur.execute(query)
        user = cur.fetchone()
        conn.close()
        mensaje = f"Bienvenido {user[1]}" if user else "Credenciales invalidas"
    return f"""
    <html><body>
      <h2>Login</h2>
      <form method="POST" action="/login">
        <input name="username" placeholder="Usuario">
        <input name="password" type="password" placeholder="Password">
        <button type="submit">Ingresar</button>
      </form>
      <p>{mensaje}</p>
    </body></html>
    """


@app.route("/edad", methods=["GET"])
def verificar_edad():
    # Caso 2: Error no controlado que expone Stack Trace con debug=True
    edad_raw = request.args.get("edad", "20")
    edad = int(edad_raw)
    return f"""
    <html><body>
      <h2>Validacion de Edad</h2>
      <form method="GET" action="/edad">
        <input name="edad" value="{edad}">
        <button type="submit">Validar</button>
      </form>
      <p>Edad registrada: {edad}</p>
    </body></html>
    """


@app.route("/quejas", methods=["GET", "POST"])
def quejas():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    if request.method == "POST":
        texto = request.form.get("comentario", "")
        cur.execute("INSERT INTO comentarios (texto) VALUES (?)", (texto,))
        conn.commit()
    rows = cur.execute("SELECT texto FROM comentarios").fetchall()
    conn.close()
    # Caso 4: XSS almacenado sin escape ni cabecera CSP
    lista_html = "".join(f"<li>{r[0]}</li>" for r in rows)
    return f"""
    <html><body>
      <h2>Quejas y Sugerencias</h2>
      <form method="POST" action="/quejas">
        <input name="comentario" placeholder="Escribe tu comentario">
        <button type="submit">Enviar</button>
      </form>
      <ul>{lista_html}</ul>
    </body></html>
    """


if __name__ == "__main__":
    init_db()
    # Modo debug activo a proposito para demostrar el Caso 2 (Stack Trace)
    app.run(host="127.0.0.1", port=5000, debug=True)