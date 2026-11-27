import os
import re
import json
import time
import secrets
import sqlite3
from datetime import date, datetime, timedelta, timezone
from functools import wraps

from flask import (Flask, g, request, session, redirect, render_template,
                   jsonify, send_from_directory, Response)
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # локальный запуск без PostgreSQL
    psycopg2 = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- конфигурация
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
IS_PG = DATABASE_URL.startswith("postgresql://") and psycopg2 is not None
if IS_PG and "sslmode" not in DATABASE_URL and ".render.com" in DATABASE_URL:
    DATABASE_URL += ("&" if "?" in DATABASE_URL else "?") + "sslmode=require"
SQLITE_PATH = os.environ.get("SQLITE_PATH", os.path.join(BASE_DIR, "tracker.db"))
ALLOW_REGISTER = os.environ.get("ALLOW_REGISTER", "1") == "1"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or "dev-only-change-me",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")),
    PERMANENT_SESSION_LIFETIME=timedelta(days=365),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# ---------------------------------------------------------------- база данных
PK = "SERIAL PRIMARY KEY" if IS_PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
REAL = "DOUBLE PRECISION"

SCHEMA = [
    f"""CREATE TABLE IF NOT EXISTS users (
        id {PK}, login TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL)""",
    f"""CREATE TABLE IF NOT EXISTS meals (
        id {PK}, user_id INTEGER NOT NULL, day TEXT NOT NULL,
        meal_type TEXT NOT NULL DEFAULT 'snack', name TEXT NOT NULL,
        grams {REAL} NOT NULL DEFAULT 0, kcal {REAL} NOT NULL DEFAULT 0,
        p {REAL} NOT NULL DEFAULT 0, f {REAL} NOT NULL DEFAULT 0, c {REAL} NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_meals_user_day ON meals (user_id, day)",
    f"""CREATE TABLE IF NOT EXISTS days (
        user_id INTEGER NOT NULL, day TEXT NOT NULL,
        water_ml INTEGER NOT NULL DEFAULT 0, weight {REAL},
        PRIMARY KEY (user_id, day))""",
    f"""CREATE TABLE IF NOT EXISTS settings (
        user_id INTEGER PRIMARY KEY,
        kcal_goal INTEGER NOT NULL DEFAULT 2200, p_goal INTEGER NOT NULL DEFAULT 150,
        f_goal INTEGER NOT NULL DEFAULT 70, c_goal INTEGER NOT NULL DEFAULT 250,
        water_goal INTEGER NOT NULL DEFAULT 3000,
        water_goal_load INTEGER NOT NULL DEFAULT 0, water_goal_cut INTEGER NOT NULL DEFAULT 0,
        target_weight {REAL}, start_weight {REAL}, weigh_date TEXT,
        stage TEXT NOT NULL DEFAULT 'normal')""",
]


def connect():
    if IS_PG:
        return psycopg2.connect(DATABASE_URL)
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = connect()
    try:
        for stmt in SCHEMA:
            cur = conn.cursor()
            try:
                cur.execute(stmt)
                conn.commit()
            except Exception:  # гонка двух воркеров при первом запуске
                conn.rollback()
            finally:
                cur.close()
    finally:
        conn.close()


def qry(sql, args=(), one=False, write=False):
    """Единая обёртка: SQL пишем с %s, для SQLite заменяем на ?."""
    if "db" not in g:
        g.db = connect()
    conn = g.db
    if IS_PG:
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    else:
        sql = sql.replace("%s", "?")
        cur = conn.cursor()
    try:
        cur.execute(sql, args)
        rows = [dict(r) for r in cur.fetchall()] if cur.description else []
        if write:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
    if one:
        return rows[0] if rows else None
    return rows


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


init_db()

# ---------------------------------------------------------------- утилиты
DEFAULTS = dict(kcal_goal=2200, p_goal=150, f_goal=70, c_goal=250, water_goal=3000,
                water_goal_load=0, water_goal_cut=0, target_weight=None,
                start_weight=None, weigh_date=None, stage="normal")
INT_FIELDS = ("kcal_goal", "p_goal", "f_goal", "c_goal", "water_goal",
              "water_goal_load", "water_goal_cut")
MEAL_TYPES = ("breakfast", "lunch", "dinner", "snack")


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def err(msg, code=400):
    return jsonify(error=msg), code


def to_float(v, lo=0.0, hi=1e6):
    if v is None or str(v).strip() == "":
        return None
    try:
        x = float(str(v).replace(",", "."))
    except ValueError:
        raise ValueError("Некорректное число")
    if x < lo or x > hi:
        raise ValueError("Число вне допустимого диапазона")
    return x


def valid_day(s):
    try:
        return date.fromisoformat(str(s)).isoformat()
    except ValueError:
        raise ValueError("Некорректная дата")


def uid():
    return session["uid"]


def api_login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return err("Нужно войти", 401)
        try:
            return fn(*a, **kw)
        except ValueError as e:
            return err(str(e))
    return wrapper


def get_settings(user_id):
    row = qry("SELECT * FROM settings WHERE user_id = %s", (user_id,), one=True)
    s = dict(DEFAULTS)
    if row:
        row.pop("user_id", None)
        s.update(row)
    return s


# ---------------------------------------------------------------- авторизация
FAILS = {}  # ip -> [timestamps]


def too_many_fails(ip):
    now = time.time()
    FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < 900]
    return len(FAILS[ip]) >= 10


@app.route("/login", methods=["GET", "POST"])
def login():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    error = None
    if request.method == "POST":
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
        login_name = (request.form.get("login") or "").strip().lower()
        password = request.form.get("password") or ""
        if not secrets.compare_digest(request.form.get("csrf", ""), session["csrf"]):
            error = "Сессия устарела, попробуйте ещё раз"
        elif too_many_fails(ip):
            error = "Слишком много попыток, подождите 15 минут"
        else:
            user = qry("SELECT id, pw_hash FROM users WHERE login = %s", (login_name,), one=True)
            if user:
                if check_password_hash(user["pw_hash"], password):
                    session.clear()
                    session.permanent = True
                    session["uid"] = user["id"]
                    session["login"] = login_name
                    return redirect("/")
                FAILS.setdefault(ip, []).append(time.time())
                error = "Неверный логин или пароль"
            elif ALLOW_REGISTER:
                if not re.fullmatch(r"[a-z0-9_.\-]{3,32}", login_name):
                    error = "Логин: 3–32 символа, латиница, цифры, _ . -"
                elif len(password) < 6:
                    error = "Пароль должен быть не короче 6 символов"
                else:
                    row = qry("INSERT INTO users (login, pw_hash, created_at) VALUES (%s, %s, %s) RETURNING id",
                              (login_name, generate_password_hash(password), now_iso()), one=True, write=True)
                    session.clear()
                    session.permanent = True
                    session["uid"] = row["id"]
                    session["login"] = login_name
                    return redirect("/")
            else:
                FAILS.setdefault(ip, []).append(time.time())
                error = "Неверный логин или пароль"
    return render_template("login.html", error=error, csrf=session["csrf"],
                           allow_register=ALLOW_REGISTER)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/")
def index():
    if "uid" not in session:
        return redirect("/login")
    return render_template("index.html", login=session.get("login", ""))


@app.route("/healthz")
def healthz():
    return "ok"


@app.route("/sw.js")
def service_worker():
    resp = send_from_directory(os.path.join(BASE_DIR, "static"), "sw.js",
                               mimetype="application/javascript")
    resp.headers["Service-Worker-Allowed"] = "/"
    resp.headers["Cache-Control"] = "no-cache"
    return resp


# ---------------------------------------------------------------- API
@app.route("/api/day/<day>")
@api_login_required
def api_day(day):
    day = valid_day(day)
    u = uid()
    meals = qry("SELECT id, meal_type, name, grams, kcal, p, f, c FROM meals "
                "WHERE user_id = %s AND day = %s ORDER BY id", (u, day))
    d = qry("SELECT water_ml, weight FROM days WHERE user_id = %s AND day = %s", (u, day), one=True) or {}
    cur = qry("SELECT day, weight FROM days WHERE user_id = %s AND weight IS NOT NULL AND day <= %s "
              "ORDER BY day DESC LIMIT 1", (u, day), one=True)
    prev = qry("SELECT day, weight FROM days WHERE user_id = %s AND weight IS NOT NULL AND day < %s "
               "ORDER BY day DESC LIMIT 1", (u, day), one=True)
    first = qry("SELECT day, weight FROM days WHERE user_id = %s AND weight IS NOT NULL "
                "ORDER BY day ASC LIMIT 1", (u,), one=True)
    settings = get_settings(u)
    start = settings["start_weight"] if settings["start_weight"] else (first["weight"] if first else None)
    return jsonify(day=day, meals=meals, water_ml=d.get("water_ml", 0), weight=d.get("weight"),
                   current_weight=cur["weight"] if cur else None,
                   current_weight_day=cur["day"] if cur else None,
                   prev_weight=prev["weight"] if prev else None,
                   prev_weight_day=prev["day"] if prev else None,
                   start_weight=start, settings=settings)


def read_meal(body):
    name = (body.get("name") or "").strip()[:120]
    if not name:
        raise ValueError("Укажите название")
    mt = body.get("meal_type") or "snack"
    if mt not in MEAL_TYPES:
        mt = "snack"
    vals = {k: to_float(body.get(k), 0, 100000) or 0.0 for k in ("grams", "kcal", "p", "f", "c")}
    return name, mt, vals


@app.route("/api/meal", methods=["POST"])
@api_login_required
def api_meal_add():
    body = request.get_json(silent=True) or {}
    day = valid_day(body.get("day"))
    name, mt, v = read_meal(body)
    row = qry("INSERT INTO meals (user_id, day, meal_type, name, grams, kcal, p, f, c, created_at) "
              "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
              (uid(), day, mt, name, v["grams"], v["kcal"], v["p"], v["f"], v["c"], now_iso()),
              one=True, write=True)
    return jsonify(id=row["id"], day=day, meal_type=mt, name=name, **v), 201


@app.route("/api/meal/<int:meal_id>", methods=["PUT"])
@api_login_required
def api_meal_edit(meal_id):
    body = request.get_json(silent=True) or {}
    name, mt, v = read_meal(body)
    row = qry("UPDATE meals SET meal_type=%s, name=%s, grams=%s, kcal=%s, p=%s, f=%s, c=%s "
              "WHERE id=%s AND user_id=%s RETURNING id",
              (mt, name, v["grams"], v["kcal"], v["p"], v["f"], v["c"], meal_id, uid()),
              one=True, write=True)
    if not row:
        return err("Запись не найдена", 404)
    return jsonify(id=meal_id, meal_type=mt, name=name, **v)


@app.route("/api/meal/<int:meal_id>", methods=["DELETE"])
@api_login_required
def api_meal_delete(meal_id):
    row = qry("DELETE FROM meals WHERE id=%s AND user_id=%s RETURNING id", (meal_id, uid()),
              one=True, write=True)
    if not row:
        return err("Запись не найдена", 404)
    return jsonify(ok=True)


@app.route("/api/water", methods=["POST"])
@api_login_required
def api_water():
    body = request.get_json(silent=True) or {}
    day = valid_day(body.get("day"))
    u = uid()
    cur = qry("SELECT water_ml FROM days WHERE user_id=%s AND day=%s", (u, day), one=True)
    current = cur["water_ml"] if cur else 0
    if body.get("value") not in (None, ""):
        new = to_float(body["value"], 0, 20000)
    else:
        new = current + (to_float(body.get("delta"), -20000, 20000) or 0)
    new = int(max(0, min(20000, round(new))))
    qry("INSERT INTO days (user_id, day, water_ml) VALUES (%s,%s,%s) "
        "ON CONFLICT (user_id, day) DO UPDATE SET water_ml = EXCLUDED.water_ml",
        (u, day, new), write=True)
    return jsonify(day=day, water_ml=new)


@app.route("/api/weight", methods=["POST"])
@api_login_required
def api_weight():
    body = request.get_json(silent=True) or {}
    day = valid_day(body.get("day"))
    w = to_float(body.get("weight"), 20, 400)  # пусто = удалить вес за день
    qry("INSERT INTO days (user_id, day, weight) VALUES (%s,%s,%s) "
        "ON CONFLICT (user_id, day) DO UPDATE SET weight = EXCLUDED.weight",
        (uid(), day, w), write=True)
    return jsonify(day=day, weight=w)


@app.route("/api/settings", methods=["GET", "POST"])
@api_login_required
def api_settings():
    u = uid()
    s = get_settings(u)
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        for k in INT_FIELDS:
            if k in body:
                v = to_float(body[k], 0, 100000)
                s[k] = int(v or 0)
        for k in ("target_weight", "start_weight"):
            if k in body:
                s[k] = to_float(body[k], 20, 400)
        if "weigh_date" in body:
            s["weigh_date"] = valid_day(body["weigh_date"]) if body["weigh_date"] else None
        if "stage" in body:
            if body["stage"] not in ("normal", "load", "cut"):
                raise ValueError("Некорректный этап")
            s["stage"] = body["stage"]
        cols = list(DEFAULTS.keys())
        placeholders = ",".join(["%s"] * (len(cols) + 1))
        updates = ",".join(f"{c}=EXCLUDED.{c}" for c in cols)
        qry(f"INSERT INTO settings (user_id,{','.join(cols)}) VALUES ({placeholders}) "
            f"ON CONFLICT (user_id) DO UPDATE SET {updates}",
            (u, *[s[c] for c in cols]), write=True)
    return jsonify(s)


@app.route("/api/history")
@api_login_required
def api_history():
    u = uid()
    out = {}
    for r in qry("SELECT day, water_ml, weight FROM days WHERE user_id=%s ORDER BY day", (u,)):
        out[r["day"]] = dict(day=r["day"], weight=r["weight"], water=r["water_ml"],
                             kcal=0, p=0, f=0, c=0)
    for r in qry("SELECT day, SUM(kcal) AS kcal, SUM(p) AS p, SUM(f) AS f, SUM(c) AS c "
                 "FROM meals WHERE user_id=%s GROUP BY day", (u,)):
        e = out.setdefault(r["day"], dict(day=r["day"], weight=None, water=0))
        e.update(kcal=round(r["kcal"] or 0), p=round(r["p"] or 0),
                 f=round(r["f"] or 0), c=round(r["c"] or 0))
    return jsonify(history=[out[k] for k in sorted(out)])


@app.route("/api/templates")
@api_login_required
def api_templates():
    rows = qry("SELECT name, COUNT(*) AS n, AVG(grams) AS grams, AVG(kcal) AS kcal, AVG(p) AS p, "
               "AVG(f) AS f, AVG(c) AS c FROM meals WHERE user_id=%s GROUP BY name "
               "ORDER BY n DESC, name LIMIT 12", (uid(),))
    tpl = [dict(name=r["name"], grams=round(r["grams"]), kcal=round(r["kcal"]),
                p=round(r["p"], 1), f=round(r["f"], 1), c=round(r["c"], 1)) for r in rows]
    return jsonify(templates=tpl)


@app.route("/api/export")
@api_login_required
def api_export():
    u = uid()
    data = dict(
        exported_at=now_iso(), login=session.get("login"), settings=get_settings(u),
        days=qry("SELECT day, water_ml, weight FROM days WHERE user_id=%s ORDER BY day", (u,)),
        meals=qry("SELECT day, meal_type, name, grams, kcal, p, f, c FROM meals "
                  "WHERE user_id=%s ORDER BY day, id", (u,)),
    )
    fname = f"tracker-export-{date.today().isoformat()}.json"
    return Response(json.dumps(data, ensure_ascii=False, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={fname}"})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
