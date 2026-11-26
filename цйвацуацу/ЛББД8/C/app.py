"""ИС «ТехПаспорт» — учёт техники в техникуме (Flask + SQLite)."""
import csv, io, os, re, secrets, shutil, sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for, Response)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("TP_DB", os.path.join(BASE, "data", "techpassport.db"))
BACKUP_DIR = os.environ.get("TP_BACKUPS", os.path.join(BASE, "backups"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("TP_SECRET", "tp-dev-secret-change-me")
app.config["PER_PAGE"] = 12

STATUSES = {"in_use": "В эксплуатации", "in_repair": "На ремонте",
            "stored": "На складе", "written_off": "Списано"}
TICKET_STATUSES = {"new": "Новая", "in_progress": "В работе",
                   "done": "Выполнена", "rejected": "Отклонена"}
PRIORITIES = {"low": "Низкий", "normal": "Обычный", "high": "Срочный"}
ROLES = {"admin": "Администратор", "technician": "Техник", "employee": "Сотрудник"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  login TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','technician','employee')),
  created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS categories(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS rooms(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  inv_no TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  category_id INTEGER REFERENCES categories(id),
  room_id INTEGER REFERENCES rooms(id),
  holder_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  model TEXT, serial TEXT,
  status TEXT NOT NULL DEFAULT 'in_use'
    CHECK(status IN ('in_use','in_repair','stored','written_off')),
  bought_on TEXT,
  price REAL CHECK(price IS NULL OR price >= 0),
  note TEXT);
CREATE TABLE IF NOT EXISTS tickets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  author_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  executor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  priority TEXT NOT NULL DEFAULT 'normal' CHECK(priority IN ('low','normal','high')),
  status TEXT NOT NULL DEFAULT 'new'
    CHECK(status IN ('new','in_progress','done','rejected')),
  problem TEXT NOT NULL, reply TEXT,
  created_at TEXT NOT NULL, closed_at TEXT);
CREATE TABLE IF NOT EXISTS device_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL, details TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  action TEXT NOT NULL, details TEXT, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS service_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL, result TEXT NOT NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  at TEXT NOT NULL);
"""


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------- база данных ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        # SQLite lower() не понимает кириллицу — подключаем свою функцию
        g.db.create_function("ulower", 1, lambda s: s.lower() if isinstance(s, str) else s)
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def q(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def run(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def log(action, details=""):
    uid = session.get("uid")
    run("INSERT INTO audit(user_id,action,details,at) VALUES(?,?,?,?)",
        (uid, action, details, now()))


def hist(device_id, action, details=""):
    run("INSERT INTO device_history(device_id,user_id,action,details,at) VALUES(?,?,?,?,?)",
        (device_id, session.get("uid"), action, details, now()))


def init_db(with_seed=True):
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.executescript(SCHEMA)
    empty = con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    con.commit()
    con.close()
    if empty and with_seed:
        from seed import fill
        fill(DB_PATH)


# ---------- безопасность ----------
@app.before_request
def load_user_and_csrf():
    g.user = None
    if session.get("uid"):
        g.user = q("SELECT * FROM users WHERE id=?", (session["uid"],), one=True)
        if g.user is None:
            session.clear()
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("_csrf", ""), session["csrf"]):
            abort(400, "Неверный токен безопасности. Обновите страницу.")


@app.template_filter("dt")
def fmt_dt(v):
    """2026-11-26 08:07:10 -> 26.11.2026 08:07"""
    try:
        return datetime.strptime(v, "%Y-%m-%d %H:%M:%S").strftime("%d.%m.%Y %H:%M")
    except (TypeError, ValueError):
        return v or "—"


@app.context_processor
def inject():
    return dict(user=g.get("user"), csrf=session.get("csrf", ""), STATUSES=STATUSES,
                TICKET_STATUSES=TICKET_STATUSES, PRIORITIES=PRIORITIES, ROLES=ROLES)


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        if g.user is None:
            return redirect(url_for("login"))
        return f(*a, **k)
    return w


def roles_required(*roles):
    def deco(f):
        @wraps(f)
        @login_required
        def w(*a, **k):
            if g.user["role"] not in roles:
                abort(403)
            return f(*a, **k)
        return w
    return deco


STAFF = ("admin", "technician")


@app.errorhandler(403)
def e403(e):
    return render_template("error.html", code=403, text="Недостаточно прав для этого действия."), 403


@app.errorhandler(404)
def e404(e):
    return render_template("error.html", code=404, text="Страница не найдена."), 404


@app.errorhandler(400)
def e400(e):
    return render_template("error.html", code=400, text=getattr(e, "description", "Неверный запрос.")), 400


# ---------- вход ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = q("SELECT * FROM users WHERE login=?", (request.form.get("login", "").strip(),), one=True)
        if u and check_password_hash(u["pw_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = u["id"]
            session["csrf"] = secrets.token_hex(16)
            log("Вход", u["login"])
            return redirect(url_for("dashboard"))
        flash("Неверный логин или пароль", "err")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        login_ = request.form.get("login", "").strip()
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        if len(name) < 5:
            flash("Укажите ФИО полностью", "err")
        elif not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", login_):
            flash("Логин: 3–30 символов, латиница, цифры, _ . -", "err")
        elif len(pw) < 6:
            flash("Пароль не короче 6 символов", "err")
        elif pw != pw2:
            flash("Пароли не совпадают", "err")
        elif q("SELECT 1 FROM users WHERE login=?", (login_,), one=True):
            flash("Такой логин уже занят", "err")
        else:
            run("INSERT INTO users(login,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                (login_, name, generate_password_hash(pw), "employee", now()))
            flash("Аккаунт создан, теперь войдите", "ok")
            return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- обзор ----------
@app.route("/")
@login_required
def dashboard():
    c = lambda s, a=(): q(s, a, one=True)[0]
    stats = dict(
        total=c("SELECT COUNT(*) FROM devices WHERE status!='written_off'"),
        repair=c("SELECT COUNT(*) FROM devices WHERE status='in_repair'"),
        stored=c("SELECT COUNT(*) FROM devices WHERE status='stored'"),
        open_t=c("SELECT COUNT(*) FROM tickets WHERE status IN ('new','in_progress')"),
        value=c("SELECT COALESCE(SUM(price),0) FROM devices WHERE status!='written_off'"))
    by_cat = q("""SELECT c.title, COUNT(d.id) n FROM categories c
                  LEFT JOIN devices d ON d.category_id=c.id AND d.status!='written_off'
                  GROUP BY c.id ORDER BY n DESC""")
    by_room = q("""SELECT r.code, r.title, COUNT(d.id) n FROM rooms r
                   LEFT JOIN devices d ON d.room_id=r.id AND d.status!='written_off'
                   GROUP BY r.id HAVING n>0 ORDER BY n DESC LIMIT 6""")
    last = q("""SELECT t.*, d.title dtitle, d.inv_no FROM tickets t JOIN devices d ON d.id=t.device_id
                WHERE t.status IN ('new','in_progress') ORDER BY t.id DESC LIMIT 5""")
    return render_template("dashboard.html", s=stats, by_cat=by_cat, by_room=by_room, last=last,
                           maxcat=max([r["n"] for r in by_cat] + [1]),
                           maxroom=max([r["n"] for r in by_room] + [1]))


# ---------- техника ----------
SORTS = {"inv": "d.inv_no", "title": "d.title COLLATE NOCASE", "date": "d.bought_on DESC",
         "price": "d.price DESC"}


def device_filter():
    where, args = ["1=1"], []
    text = request.args.get("q", "").strip()
    if text:
        like = f"%{text.lower()}%"
        where.append("(ulower(d.inv_no) LIKE ? OR ulower(d.title) LIKE ? OR ulower(IFNULL(d.model,'')) LIKE ? OR ulower(IFNULL(d.serial,'')) LIKE ?)")
        args += [like] * 4
    for key, col in (("cat", "d.category_id"), ("room", "d.room_id"), ("st", "d.status")):
        v = request.args.get(key, "")
        if v:
            where.append(f"{col}=?")
            args.append(v)
    return " AND ".join(where), args


BASE_SQL = """SELECT d.*, c.title cat, r.code room_code, r.title room_title, u.full_name holder
              FROM devices d LEFT JOIN categories c ON c.id=d.category_id
              LEFT JOIN rooms r ON r.id=d.room_id LEFT JOIN users u ON u.id=d.holder_id"""


@app.route("/devices")
@login_required
def devices():
    w, a = device_filter()
    order = SORTS.get(request.args.get("sort", "inv"), "d.inv_no")
    page = max(1, request.args.get("page", 1, type=int))
    total = q(f"SELECT COUNT(*) FROM devices d WHERE {w}", a, one=True)[0]
    per = app.config["PER_PAGE"]
    rows = q(f"{BASE_SQL} WHERE {w} ORDER BY {order} LIMIT ? OFFSET ?", a + [per, (page - 1) * per])
    args = {k: v for k, v in request.args.items() if k != "page"}
    return render_template("devices.html", rows=rows, total=total, page=page,
                           pages=max(1, -(-total // per)), args=args,
                           cats=q("SELECT * FROM categories ORDER BY title"),
                           rooms=q("SELECT * FROM rooms ORDER BY code"))


@app.route("/devices/export.csv")
@roles_required(*STAFF)
def devices_csv():
    w, a = device_filter()
    rows = q(f"{BASE_SQL} WHERE {w} ORDER BY d.inv_no", a)
    out = io.StringIO()
    wr = csv.writer(out, delimiter=";")
    wr.writerow(["Инв. номер", "Наименование", "Категория", "Модель", "Серийный номер",
                 "Кабинет", "Ответственный", "Статус", "Дата покупки", "Стоимость"])
    for r in rows:
        wr.writerow([r["inv_no"], r["title"], r["cat"], r["model"], r["serial"], r["room_code"],
                     r["holder"], STATUSES[r["status"]], r["bought_on"], r["price"]])
    log("Экспорт CSV", f"{len(rows)} записей")
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=devices.csv"})


def read_device_form():
    f = request.form
    err = []
    inv, title = f.get("inv_no", "").strip(), f.get("title", "").strip()
    if not inv:
        err.append("Укажите инвентарный номер")
    if not title:
        err.append("Укажите наименование")
    price = f.get("price", "").replace(",", ".").strip()
    try:
        price = float(price) if price else None
        if price is not None and price < 0:
            raise ValueError
    except ValueError:
        err.append("Стоимость должна быть неотрицательным числом")
        price = None
    if f.get("status") not in STATUSES:
        err.append("Недопустимый статус")
    vals = dict(inv_no=inv, title=title, category_id=f.get("category_id") or None,
                room_id=f.get("room_id") or None, holder_id=f.get("holder_id") or None,
                model=f.get("model", "").strip(), serial=f.get("serial", "").strip(),
                status=f.get("status", "in_use"), bought_on=f.get("bought_on") or None,
                price=price, note=f.get("note", "").strip())
    return vals, err


def form_lists():
    return dict(cats=q("SELECT * FROM categories ORDER BY title"),
                rooms=q("SELECT * FROM rooms ORDER BY code"),
                people=q("SELECT id, full_name FROM users ORDER BY full_name"))


@app.route("/devices/new", methods=["GET", "POST"])
@roles_required(*STAFF)
def device_new():
    d = {"status": "in_use"}
    if request.method == "POST":
        d, err = read_device_form()
        if not err and q("SELECT 1 FROM devices WHERE inv_no=?", (d["inv_no"],), one=True):
            err.append("Инвентарный номер уже существует")
        if err:
            for e in err:
                flash(e, "err")
        else:
            cols = ",".join(d)
            did = run(f"INSERT INTO devices({cols}) VALUES({','.join('?' * len(d))})", list(d.values()))
            hist(did, "Постановка на учёт", f"Инв. № {d['inv_no']}")
            log("Добавлена техника", d["inv_no"])
            flash("Техника поставлена на учёт", "ok")
            return redirect(url_for("device_view", did=did))
    return render_template("device_form.html", d=d, new=True, **form_lists())


@app.route("/devices/<int:did>")
@login_required
def device_view(did):
    d = q(f"{BASE_SQL} WHERE d.id=?", (did,), one=True) or abort(404)
    history = q("""SELECT h.*, u.full_name FROM device_history h LEFT JOIN users u ON u.id=h.user_id
                   WHERE device_id=? ORDER BY h.id DESC""", (did,))
    tix = q("""SELECT t.*, u.full_name author FROM tickets t JOIN users u ON u.id=t.author_id
               WHERE device_id=? ORDER BY t.id DESC""", (did,))
    return render_template("device_view.html", d=d, history=history, tix=tix,
                           rooms_all=q("SELECT * FROM rooms ORDER BY code"))


@app.route("/devices/<int:did>/edit", methods=["GET", "POST"])
@roles_required(*STAFF)
def device_edit(did):
    old = q("SELECT * FROM devices WHERE id=?", (did,), one=True) or abort(404)
    d = dict(old)
    if request.method == "POST":
        d, err = read_device_form()
        if not err and q("SELECT 1 FROM devices WHERE inv_no=? AND id!=?", (d["inv_no"], did), one=True):
            err.append("Инвентарный номер уже используется")
        if err:
            for e in err:
                flash(e, "err")
            d["id"] = did
        else:
            sets = ",".join(f"{k}=?" for k in d)
            run(f"UPDATE devices SET {sets} WHERE id=?", list(d.values()) + [did])
            changed = [k for k in d if str(d[k] or "") != str(old[k] or "")]
            hist(did, "Изменение карточки", "Изменено: " + ", ".join(changed) if changed else "Без изменений")
            log("Изменена техника", d["inv_no"])
            flash("Изменения сохранены", "ok")
            return redirect(url_for("device_view", did=did))
    d["id"] = did
    return render_template("device_form.html", d=d, new=False, **form_lists())


@app.route("/devices/<int:did>/status", methods=["POST"])
@roles_required(*STAFF)
def device_status(did):
    st = request.form.get("status")
    if st not in STATUSES:
        abort(400)
    d = q("SELECT * FROM devices WHERE id=?", (did,), one=True) or abort(404)
    room = request.form.get("room_id")
    if room and str(room) != str(d["room_id"]):
        run("UPDATE devices SET room_id=? WHERE id=?", (room, did))
        r = q("SELECT code FROM rooms WHERE id=?", (room,), one=True)
        hist(did, "Перемещение", f"Новое место: {r['code']}")
    if st != d["status"]:
        run("UPDATE devices SET status=? WHERE id=?", (st, did))
        hist(did, "Смена статуса", f"{STATUSES[d['status']]} → {STATUSES[st]}")
    log("Статус техники", f"{d['inv_no']}: {STATUSES[st]}")
    flash("Данные обновлены", "ok")
    return redirect(url_for("device_view", did=did))


@app.route("/devices/<int:did>/delete", methods=["POST"])
@roles_required("admin")
def device_delete(did):
    d = q("SELECT inv_no FROM devices WHERE id=?", (did,), one=True) or abort(404)
    run("DELETE FROM devices WHERE id=?", (did,))
    log("Удалена техника", d["inv_no"])
    flash("Запись удалена", "ok")
    return redirect(url_for("devices"))


# ---------- заявки ----------
@app.route("/tickets")
@login_required
def tickets():
    st = request.args.get("st", "")
    where, args = ["1=1"], []
    if g.user["role"] == "employee":
        where.append("t.author_id=?")
        args.append(g.user["id"])
    if st in TICKET_STATUSES:
        where.append("t.status=?")
        args.append(st)
    rows = q(f"""SELECT t.*, d.title dtitle, d.inv_no, a.full_name author, e.full_name executor
                 FROM tickets t JOIN devices d ON d.id=t.device_id JOIN users a ON a.id=t.author_id
                 LEFT JOIN users e ON e.id=t.executor_id WHERE {' AND '.join(where)}
                 ORDER BY CASE t.status WHEN 'new' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,
                 CASE t.priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END, t.id DESC""", args)
    return render_template("tickets.html", rows=rows, st=st)


@app.route("/tickets/new", methods=["GET", "POST"])
@login_required
def ticket_new():
    pre = request.args.get("device", type=int)
    if request.method == "POST":
        did = request.form.get("device_id", type=int)
        prob = request.form.get("problem", "").strip()
        pr = request.form.get("priority", "normal")
        dev = q("SELECT * FROM devices WHERE id=?", (did,), one=True)
        if not dev or dev["status"] == "written_off":
            flash("Выберите технику из списка (списанная недоступна)", "err")
        elif len(prob) < 5 or pr not in PRIORITIES:
            flash("Опишите неисправность (не менее 5 символов)", "err")
        else:
            run("INSERT INTO tickets(device_id,author_id,priority,problem,created_at) VALUES(?,?,?,?,?)",
                (did, g.user["id"], pr, prob, now()))
            hist(did, "Заявка на ремонт", prob[:80])
            log("Новая заявка", dev["inv_no"])
            flash("Заявка отправлена", "ok")
            return redirect(url_for("tickets"))
        pre = did
    devs = q("SELECT d.id, d.inv_no, d.title, r.code FROM devices d LEFT JOIN rooms r ON r.id=d.room_id "
             "WHERE d.status!='written_off' ORDER BY d.inv_no")
    return render_template("ticket_form.html", devs=devs, pre=pre)


@app.route("/tickets/<int:tid>/update", methods=["POST"])
@roles_required(*STAFF)
def ticket_update(tid):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True) or abort(404)
    st = request.form.get("status")
    if st not in TICKET_STATUSES:
        abort(400)
    reply = request.form.get("reply", "").strip()
    closed = now() if st in ("done", "rejected") else None
    run("UPDATE tickets SET status=?, reply=?, executor_id=?, closed_at=? WHERE id=?",
        (st, reply, g.user["id"], closed, tid))
    dev = q("SELECT * FROM devices WHERE id=?", (t["device_id"],), one=True)
    if dev["status"] != "written_off":
        new = "in_repair" if st == "in_progress" else ("in_use" if st in ("done", "rejected") and dev["status"] == "in_repair" else dev["status"])
        if new != dev["status"]:
            run("UPDATE devices SET status=? WHERE id=?", (new, dev["id"]))
            hist(dev["id"], "Смена статуса", f"{STATUSES[dev['status']]} → {STATUSES[new]} (заявка №{tid})")
    log("Заявка обновлена", f"№{tid}: {TICKET_STATUSES[st]}")
    flash("Заявка обновлена", "ok")
    return redirect(url_for("tickets", st=request.form.get("back", "")))


@app.route("/tickets/<int:tid>/delete", methods=["POST"])
@login_required
def ticket_delete(tid):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True) or abort(404)
    own = t["author_id"] == g.user["id"] and t["status"] == "new"
    if not (own or g.user["role"] == "admin"):
        abort(403)
    run("DELETE FROM tickets WHERE id=?", (tid,))
    log("Заявка удалена", f"№{tid}")
    flash("Заявка удалена", "ok")
    return redirect(url_for("tickets"))


# ---------- справочники и пользователи ----------
@app.route("/dicts", methods=["GET", "POST"])
@roles_required("admin")
def dicts():
    if request.method == "POST":
        kind = request.form.get("kind")
        try:
            if kind == "cat" and request.form.get("title", "").strip():
                run("INSERT INTO categories(title) VALUES(?)", (request.form["title"].strip(),))
                log("Справочник", "категория " + request.form["title"].strip())
            elif kind == "room" and request.form.get("code", "").strip() and request.form.get("title", "").strip():
                run("INSERT INTO rooms(code,title) VALUES(?,?)",
                    (request.form["code"].strip(), request.form["title"].strip()))
                log("Справочник", "помещение " + request.form["code"].strip())
            else:
                flash("Заполните все поля", "err")
                return redirect(url_for("dicts"))
            flash("Добавлено", "ok")
        except sqlite3.IntegrityError:
            flash("Такое значение уже есть", "err")
        return redirect(url_for("dicts"))
    return render_template("dicts.html",
        cats=q("SELECT c.*, (SELECT COUNT(*) FROM devices WHERE category_id=c.id) n FROM categories c ORDER BY title"),
        rooms=q("SELECT r.*, (SELECT COUNT(*) FROM devices WHERE room_id=r.id) n FROM rooms r ORDER BY code"))


@app.route("/dicts/<kind>/<int:rid>/delete", methods=["POST"])
@roles_required("admin")
def dict_delete(kind, rid):
    table = {"cat": "categories", "room": "rooms"}.get(kind) or abort(404)
    col = "category_id" if kind == "cat" else "room_id"
    if q(f"SELECT 1 FROM devices WHERE {col}=?", (rid,), one=True):
        flash("Нельзя удалить: значение используется в карточках техники", "err")
    else:
        run(f"DELETE FROM {table} WHERE id=?", (rid,))
        log("Справочник", f"удалено значение {kind} #{rid}")
        flash("Удалено", "ok")
    return redirect(url_for("dicts"))


@app.route("/users", methods=["GET", "POST"])
@roles_required("admin")
def users():
    if request.method == "POST":
        f = request.form
        role = f.get("role")
        if (len(f.get("full_name", "").strip()) < 5 or not re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", f.get("login", ""))
                or len(f.get("password", "")) < 6 or role not in ROLES):
            flash("Проверьте ФИО, логин (латиница), пароль (от 6 символов) и роль", "err")
        elif q("SELECT 1 FROM users WHERE login=?", (f["login"],), one=True):
            flash("Логин занят", "err")
        else:
            run("INSERT INTO users(login,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                (f["login"], f["full_name"].strip(), generate_password_hash(f["password"]), role, now()))
            log("Создан пользователь", f["login"])
            flash("Пользователь создан", "ok")
        return redirect(url_for("users"))
    return render_template("users.html", rows=q("SELECT * FROM users ORDER BY role, full_name"))


@app.route("/users/<int:uid>/edit", methods=["POST"])
@roles_required("admin")
def user_edit(uid):
    if uid == g.user["id"]:
        flash("Свою учётную запись менять нельзя", "err")
        return redirect(url_for("users"))
    u = q("SELECT * FROM users WHERE id=?", (uid,), one=True) or abort(404)
    act = request.form.get("act")
    if act == "role" and request.form.get("role") in ROLES:
        run("UPDATE users SET role=? WHERE id=?", (request.form["role"], uid))
        log("Смена роли", f"{u['login']} → {request.form['role']}")
    elif act == "pw" and len(request.form.get("password", "")) >= 6:
        run("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(request.form["password"]), uid))
        log("Смена пароля", u["login"])
    elif act == "del":
        run("DELETE FROM users WHERE id=?", (uid,))
        log("Удалён пользователь", u["login"])
    else:
        flash("Некорректные данные (пароль — от 6 символов)", "err")
        return redirect(url_for("users"))
    flash("Готово", "ok")
    return redirect(url_for("users"))


@app.route("/audit")
@roles_required("admin")
def audit():
    rows = q("""SELECT a.*, u.full_name FROM audit a LEFT JOIN users u ON u.id=a.user_id
                ORDER BY a.id DESC LIMIT 300""")
    return render_template("audit.html", rows=rows)


# ---------- резервное копирование и обслуживание ----------
def backups_list():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    items = []
    for n in sorted(os.listdir(BACKUP_DIR), reverse=True):
        if n.endswith(".db"):
            p = os.path.join(BACKUP_DIR, n)
            items.append(dict(name=n, size=os.path.getsize(p) / 1024,
                              at=datetime.fromtimestamp(os.path.getmtime(p)).strftime("%d.%m.%Y %H:%M")))
    return items


def svc(kind, result):
    run("INSERT INTO service_log(kind,result,user_id,at) VALUES(?,?,?,?)",
        (kind, result, g.user["id"], now()))


@app.route("/backup")
@roles_required("admin")
def backup():
    return render_template("backup.html", items=backups_list(),
                           journal=q("""SELECT s.*, u.full_name FROM service_log s
                                        LEFT JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 15"""),
                           dbsize=os.path.getsize(DB_PATH) / 1024)


@app.route("/backup/create", methods=["POST"])
@roles_required("admin")
def backup_create():
    name = "tp_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".db"
    dst = sqlite3.connect(os.path.join(BACKUP_DIR, name))
    get_db().backup(dst)
    dst.close()
    n = q("SELECT COUNT(*) FROM devices", one=True)[0]
    svc("Резервная копия", f"Создан файл {name}, записей о технике: {n}")
    log("Резервная копия", name)
    flash(f"Резервная копия создана: {name}", "ok")
    return redirect(url_for("backup"))


@app.route("/backup/download/<name>")
@roles_required("admin")
def backup_download(name):
    if not re.fullmatch(r"[\w.-]+\.db", name):
        abort(404)
    return send_from_directory(BACKUP_DIR, name, as_attachment=True)


@app.route("/backup/restore/<name>", methods=["POST"])
@roles_required("admin")
def backup_restore(name):
    if not re.fullmatch(r"[\w.-]+\.db", name) or not os.path.exists(os.path.join(BACKUP_DIR, name)):
        abort(404)
    src = os.path.join(BACKUP_DIR, name)
    safe = "tp_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_before_restore.db"
    dst = sqlite3.connect(os.path.join(BACKUP_DIR, safe))
    get_db().backup(dst)
    dst.close()
    g.db.close()
    g.pop("db", None)
    shutil.copyfile(src, DB_PATH)
    flash(f"База восстановлена из {name}. Прежнее состояние сохранено в {safe}", "ok")
    session.clear()
    return redirect(url_for("login"))


@app.route("/backup/check", methods=["POST"])
@roles_required("admin")
def backup_check():
    res = get_db().execute("PRAGMA integrity_check").fetchone()[0]
    fk = get_db().execute("PRAGMA foreign_key_check").fetchall()
    ok = res == "ok" and not fk
    msg = "Проверка пройдена: ошибок не найдено" if ok else f"Обнаружены ошибки: {res}, нарушений связей: {len(fk)}"
    svc("Проверка целостности", msg)
    flash(msg, "ok" if ok else "err")
    return redirect(url_for("backup"))


@app.route("/backup/vacuum", methods=["POST"])
@roles_required("admin")
def backup_vacuum():
    before = os.path.getsize(DB_PATH)
    c = sqlite3.connect(DB_PATH)
    c.execute("VACUUM")
    c.close()
    after = os.path.getsize(DB_PATH)
    msg = f"База оптимизирована: {before / 1024:.1f} КБ → {after / 1024:.1f} КБ"
    svc("Оптимизация (VACUUM)", msg)
    flash(msg, "ok")
    return redirect(url_for("backup"))


init_db()

def free_port(start):
    import socket
    for p in range(start, start + 20):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0:
                return p
    return start


if __name__ == "__main__":
    port = free_port(int(os.environ.get("PORT", 5000)))
    print(f"\n  ТехПаспорт запущен: http://127.0.0.1:{port}\n  Закройте это окно, чтобы остановить систему.\n")
    if os.environ.get("TP_NO_BROWSER") != "1":
        import threading, webbrowser
        threading.Timer(1.2, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    app.run(host="127.0.0.1", port=port, debug=False)
