# -*- coding: utf-8 -*-
"""МебельУчёт — учёт мебельного производства. Flask + SQLite (БД furniture_production.db)."""
import csv
import hmac
import io
import math
import os
import random
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, g, Response, jsonify, abort
)
from markupsafe import Markup
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'furniture_production.db')
SECRET_PATH = os.path.join(BASE_DIR, '.secret_key')

MAX_FAILED_ATTEMPTS = 3
INACTIVITY_BLOCK_DAYS = 30
MIN_PASSWORD_LENGTH = 5
MAX_LOGIN_LENGTH = 64
USER_ROLES = ('user', 'admin', 'viewer')
ROLE_TITLES = {'admin': 'Администратор', 'user': 'Сотрудник', 'viewer': 'Наблюдатель'}
DATETIME_FORMAT = '%Y-%m-%d %H:%M:%S'
DATE_FORMAT = '%Y-%m-%d'

KIND_PRODUCT, KIND_MATERIAL, KIND_OPERATION = 1, 2, 3  # вид_номенклатуры


def load_secret_key():
    """Секретный ключ хранится рядом с приложением (создаётся при первом запуске)."""
    env_key = os.environ.get('FURNITURE_SECRET_KEY')
    if env_key:
        return env_key
    if not os.path.exists(SECRET_PATH):
        with open(SECRET_PATH, 'w') as fh:
            fh.write(secrets.token_hex(32))
    with open(SECRET_PATH) as fh:
        return fh.read().strip()


app = Flask(__name__)
app.secret_key = load_secret_key()
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'


# ---------- База данных ----------

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Добавляет к базе служебные таблицы (users, journal). Таблицы предметной области не трогает."""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            is_blocked INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            first_login INTEGER DEFAULT 1,
            last_login TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            unblocked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS journal (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation TEXT NOT NULL,
            details TEXT,
            employee TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
    ''')
    if db.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0:
        seed = [
            ('admin', 'admin123', 'admin', 0),
            ('ivanova', '12345', 'user', 1),
            ('petrov', '12345', 'user', 0),
            ('viewer1', '12345', 'viewer', 0),
        ]
        db.executemany(
            'INSERT INTO users (login, password_hash, role, first_login) VALUES (?, ?, ?, ?)',
            [(l, generate_password_hash(p), r, f) for l, p, r, f in seed]
        )
    db.commit()
    db.close()


def log_operation(operation, details=None):
    db = get_db()
    db.execute(
        'INSERT INTO journal (operation, details, employee, created_at) VALUES (?, ?, ?, ?)',
        (operation, details, session.get('login'), datetime.now().strftime(DATETIME_FORMAT))
    )


# ---------- Декораторы доступа ----------

def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Доступ запрещён: раздел доступен только администратору', 'error')
            return redirect(url_for('dashboard'))
        return view(*args, **kwargs)
    return wrapper


def write_required(view):
    """Изменять данные могут сотрудники и администраторы; наблюдатель — только просмотр."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        if session.get('role') not in ('user', 'admin'):
            flash('Доступ запрещён: роль «Наблюдатель» не позволяет изменять данные', 'error')
            return redirect(request.referrer or url_for('dashboard'))
        return view(*args, **kwargs)
    return wrapper


def is_inactive_too_long(user):
    moments = []
    for column in ('last_login', 'created_at', 'unblocked_at'):
        if user[column]:
            try:
                moments.append(datetime.strptime(user[column], DATETIME_FORMAT))
            except ValueError:
                continue
    if not moments:
        return False
    return datetime.now() - max(moments) > timedelta(days=INACTIVITY_BLOCK_DAYS)


# ---------- Защита форм (CSRF), смена пароля, ошибки ----------

def csrf_token():
    if '_csrf' not in session:
        session['_csrf'] = secrets.token_hex(16)
    return session['_csrf']


@app.before_request
def csrf_protect():
    if request.method == 'POST':
        sent = request.form.get('_csrf', '')
        if not sent or not hmac.compare_digest(sent, session.get('_csrf', '')):
            flash('Сессия формы устарела. Повторите действие', 'error')
            return redirect(url_for('dashboard' if 'user_id' in session else 'login'))
    return None


@app.before_request
def force_password_change():
    if 'user_id' not in session:
        return None
    if request.endpoint in ('change_password', 'logout', 'static'):
        return None
    user = get_db().execute(
        'SELECT first_login, is_blocked FROM users WHERE id = ?', (session['user_id'],)
    ).fetchone()
    if user is None or user['is_blocked']:
        session.clear()
        flash('Вы заблокированы. Обратитесь к администратору', 'error')
        return redirect(url_for('login'))
    if user['first_login']:
        return redirect(url_for('change_password'))
    return None


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.exception('Непредвиденная ошибка: %s', error)
    flash('Произошла непредвиденная ошибка. Повторите действие или обратитесь к администратору', 'error')
    return redirect(url_for('dashboard' if 'user_id' in session else 'login'))


@app.context_processor
def inject_globals():
    return {
        'current_user_login': session.get('login', ''),
        'current_user_role': session.get('role', ''),
        'role_titles': ROLE_TITLES,
        'can_edit': session.get('role') in ('user', 'admin'),
        'csrf_field': lambda: Markup(
            '<input type="hidden" name="_csrf" value="%s">' % csrf_token()),
    }


@app.template_filter('money')
def money_filter(value):
    value = float(value or 0)
    return '{:,.2f}'.format(value).replace(',', '\u00a0').replace('.', ',')


@app.template_filter('qty')
def qty_filter(value):
    if value is None:
        return ''
    text = format(float(value), 'f').rstrip('0').rstrip('.')
    return text or '0'


# ---------- Разбор введённых значений ----------

def parse_number(raw, minimum=None, strictly_positive=False):
    """Число из строки формы (допускается запятая). None — если не число или вне диапазона."""
    try:
        value = float(str(raw).strip().replace(',', '.').replace('\u00a0', ''))
    except ValueError:
        return None
    if not math.isfinite(value):
        return None
    if strictly_positive and value <= 0:
        return None
    if minimum is not None and value < minimum:
        return None
    return value


def parse_int(raw, minimum=1):
    try:
        value = int(str(raw).strip())
    except ValueError:
        return None
    return value if value >= minimum else None


def valid_date(raw):
    try:
        datetime.strptime(raw, DATE_FORMAT)
        return True
    except ValueError:
        return False


def clean(raw):
    raw = (raw or '').strip()
    return raw or None


def options_of(sql, params=()):
    return [(r[0], r[1]) for r in get_db().execute(sql, params).fetchall()]


def field(name, label, kind='text', value='', required=False, options=None, **attrs):
    return {'name': name, 'label': label, 'type': kind, 'value': value,
            'required': required, 'options': options or [], 'attrs': attrs}


def fill_from_form(fields):
    for f in fields:
        f['value'] = request.form.get(f['name'], '').strip()
    return fields


def render_form(title, subtitle, fields, action, back_url, page, submit='Сохранить'):
    return render_template('form.html', title=title, subtitle=subtitle, fields=fields,
                           action=action, back_url=back_url, page=page, submit=submit)


def integrity_message(error, default):
    text = str(error)
    if 'FOREIGN KEY' in text:
        return default
    if 'UNIQUE' in text:
        return 'Запись с такими данными уже существует (нарушена уникальность)'
    if 'CHECK' in text:
        return 'Значение не соответствует ограничениям базы данных'
    return 'Не удалось сохранить данные: нарушено ограничение базы данных'


# ---------- Авторизация и капча-пазл ----------

PUZZLE_PIECE_COUNT = 4
INVALID_CREDENTIALS_MESSAGE = ('Вы ввели неверный логин или пароль. '
                               'Пожалуйста проверьте ещё раз введенные данные')
BLOCKED_MESSAGE = 'Вы заблокированы. Обратитесь к администратору'


def create_shuffled_puzzle_order():
    correct_order = list(range(PUZZLE_PIECE_COUNT))
    shuffled = correct_order[:]
    while shuffled == correct_order:
        random.shuffle(shuffled)
    return shuffled


def parse_puzzle_order(raw_value):
    try:
        order = [int(part) for part in raw_value.split(',')]
    except (AttributeError, ValueError):
        return None
    if sorted(order) != list(range(PUZZLE_PIECE_COUNT)):
        return None
    return order


def check_puzzle_answer(raw_value):
    """None — пазл не предъявлялся или ответ нечитаем; иначе True/False."""
    issued = session.pop('puzzle_issued', None)
    submitted = parse_puzzle_order(raw_value)
    if issued is None or submitted is None:
        return None
    return submitted == list(range(PUZZLE_PIECE_COUNT))


def register_failed_attempt(db, user, message):
    attempts = user['failed_attempts'] + 1
    should_block = attempts >= MAX_FAILED_ATTEMPTS
    db.execute('UPDATE users SET failed_attempts = ?, is_blocked = ? WHERE id = ?',
               (attempts, 1 if should_block else 0, user['id']))
    db.commit()
    flash(BLOCKED_MESSAGE if should_block else message, 'error')


@app.route('/captcha/new')
def captcha_new():
    order = create_shuffled_puzzle_order()
    session['puzzle_issued'] = order
    return jsonify({'order': order})


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        login_name = request.form.get('login', '').strip()
        password = request.form.get('password', '')
        puzzle_result = check_puzzle_answer(request.form.get('puzzle_order', ''))

        if not login_name or not password:
            flash('Заполните все обязательные поля', 'error')
            return render_template('login.html')

        db = get_db()
        user = db.execute('SELECT * FROM users WHERE login = ?', (login_name,)).fetchone()

        if user is None:
            flash(INVALID_CREDENTIALS_MESSAGE, 'error')
            return render_template('login.html')

        if user['is_blocked']:
            flash(BLOCKED_MESSAGE, 'error')
            return render_template('login.html')

        if is_inactive_too_long(user):
            db.execute('UPDATE users SET is_blocked = 1 WHERE id = ?', (user['id'],))
            db.commit()
            flash(BLOCKED_MESSAGE, 'error')
            return render_template('login.html')

        if puzzle_result is None:
            flash('Пройдите проверку «Я не робот»: соберите изображение из фрагментов', 'error')
            return render_template('login.html')

        if not puzzle_result:
            register_failed_attempt(
                db, user, 'Изображение собрано неверно. Нажмите «Я не робот» и соберите картинку ещё раз')
            return render_template('login.html')

        if not check_password_hash(user['password_hash'], password):
            register_failed_attempt(db, user, INVALID_CREDENTIALS_MESSAGE)
            return render_template('login.html')

        db.execute('UPDATE users SET failed_attempts = 0, last_login = ? WHERE id = ?',
                   (datetime.now().strftime(DATETIME_FORMAT), user['id']))
        db.commit()

        session.clear()
        session['user_id'] = user['id']
        session['login'] = user['login']
        session['role'] = user['role']
        flash('Вы успешно авторизовались', 'success')
        return redirect(url_for('change_password' if user['first_login'] else 'dashboard'))

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Вы вышли из системы', 'success')
    return redirect(url_for('login'))


def is_first_login():
    user = get_db().execute(
        'SELECT first_login FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    return bool(user and user['first_login'])


@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    if request.method == 'POST':
        current = request.form.get('current_password', '')
        new = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')
        forced = is_first_login()

        if not current or not new or not confirm:
            flash('Заполните все обязательные поля', 'error')
            return render_template('change_password.html', forced=forced, page='change_password')
        if len(new) < MIN_PASSWORD_LENGTH:
            flash('Новый пароль должен содержать не менее %d символов' % MIN_PASSWORD_LENGTH, 'error')
            return render_template('change_password.html', forced=forced, page='change_password')

        db = get_db()
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        if not check_password_hash(user['password_hash'], current):
            flash('Текущий пароль введён неверно', 'error')
            return render_template('change_password.html', forced=forced, page='change_password')
        if new != confirm:
            flash('Новый пароль и подтверждение не совпадают', 'error')
            return render_template('change_password.html', forced=forced, page='change_password')
        if new == current:
            flash('Новый пароль должен отличаться от текущего', 'error')
            return render_template('change_password.html', forced=forced, page='change_password')

        db.execute('UPDATE users SET password_hash = ?, first_login = 0 WHERE id = ?',
                   (generate_password_hash(new), user['id']))
        db.commit()
        flash('Пароль успешно изменён', 'success')
        return redirect(url_for('dashboard'))

    return render_template('change_password.html', forced=is_first_login(), page='change_password')


# ---------- Рабочий стол ----------

@app.route('/')
@login_required
def dashboard():
    db = get_db()

    def count(sql):
        return db.execute(sql).fetchone()[0]

    stats = {
        'partners': count('SELECT COUNT(*) FROM контрагент'),
        'items': count('SELECT COUNT(*) FROM номенклатура'),
        'specs': count('SELECT COUNT(*) FROM спецификация'),
        'orders': count('SELECT COUNT(*) FROM заказ_покупателя'),
        'production': count('SELECT COUNT(*) FROM заказ_на_производство'),
    }
    no_price = count('''SELECT COUNT(*) FROM номенклатура н
                        WHERE н.код_вида <> %d AND NOT EXISTS
                        (SELECT 1 FROM цена ц WHERE ц.код_номенклатуры = н.код_номенклатуры)''' % KIND_PRODUCT)
    no_spec = count('''SELECT COUNT(*) FROM номенклатура н
                       WHERE н.код_вида = %d AND NOT EXISTS
                       (SELECT 1 FROM спецификация с WHERE с.код_продукции = н.код_номенклатуры)''' % KIND_PRODUCT)
    recent_orders = db.execute(ORDERS_SQL + ' ORDER BY з.дата_заказа DESC, з.номер DESC LIMIT 5').fetchall()
    journal = db.execute('SELECT * FROM journal ORDER BY id DESC LIMIT 8').fetchall()
    return render_template('dashboard.html', stats=stats, no_price=no_price, no_spec=no_spec,
                           recent_orders=recent_orders, journal=journal, page='dashboard')


# ---------- Контрагенты ----------

def partner_fields(values=None):
    values = values or {}
    return [
        field('name', 'Наименование', required=True, value=values.get('наименование', ''), maxlength=200),
        field('type_id', 'Тип контрагента', 'select', required=True,
              value=str(values.get('код_типа_контрагента', '')),
              options=options_of('SELECT код_типа_контрагента, название_типа FROM тип_контрагента ORDER BY 2')),
        field('inn', 'ИНН (10–12 цифр)', value=values.get('инн') or '', maxlength=12, pattern='[0-9]{10,12}'),
        field('address', 'Адрес', value=values.get('адрес') or '', maxlength=300),
        field('phone', 'Телефон', 'tel', value=values.get('телефон') or '', maxlength=40),
    ]


def validate_partner(form):
    name = form.get('name', '').strip()
    inn = clean(form.get('inn'))
    if not name or not form.get('type_id'):
        return None, 'Заполните все обязательные поля'
    if len(name) > 200:
        return None, 'Наименование не должно быть длиннее 200 символов'
    if inn and not (inn.isdigit() and 10 <= len(inn) <= 12):
        return None, 'ИНН должен состоять из 10–12 цифр'
    type_id = parse_int(form.get('type_id'))
    exists = get_db().execute(
        'SELECT 1 FROM тип_контрагента WHERE код_типа_контрагента = ?', (type_id,)).fetchone()
    if not exists:
        return None, 'Выберите тип контрагента из списка'
    return (name, inn, clean(form.get('address')), clean(form.get('phone')), type_id), None


@app.route('/partners')
@login_required
def partners():
    search = request.args.get('search', '').strip()
    type_id = request.args.get('type_id', '').strip()
    sql = '''SELECT к.*, т.название_типа FROM контрагент к
             JOIN тип_контрагента т ON т.код_типа_контрагента = к.код_типа_контрагента WHERE 1=1'''
    params = []
    if search:
        sql += ' AND (к.наименование LIKE ? OR к.инн LIKE ? OR к.адрес LIKE ?)'
        params += ['%' + search + '%'] * 3
    if type_id.isdigit():
        sql += ' AND к.код_типа_контрагента = ?'
        params.append(int(type_id))
    rows = get_db().execute(sql + ' ORDER BY к.наименование', params).fetchall()
    types = options_of('SELECT код_типа_контрагента, название_типа FROM тип_контрагента ORDER BY 2')
    return render_template('partners.html', rows=rows, types=types, search=search,
                           type_id=type_id, page='partners')


@app.route('/partners/new', methods=['GET', 'POST'])
@write_required
def partner_new():
    fields = partner_fields()
    if request.method == 'POST':
        data, error = validate_partner(request.form)
        if error:
            flash(error, 'error')
            return render_form('Новый контрагент', 'Добавление контрагента', fill_from_form(fields),
                               url_for('partner_new'), url_for('partners'), 'partners', 'Добавить')
        try:
            db = get_db()
            db.execute('INSERT INTO контрагент (наименование, инн, адрес, телефон, код_типа_контрагента) '
                       'VALUES (?, ?, ?, ?, ?)', data)
            log_operation('Контрагент добавлен', data[0])
            db.commit()
        except sqlite3.IntegrityError as exc:
            get_db().rollback()
            flash(integrity_message(exc, 'Нарушена связь с другими данными').replace(
                'такими данными', 'таким ИНН'), 'error')
            return render_form('Новый контрагент', 'Добавление контрагента', fill_from_form(fields),
                               url_for('partner_new'), url_for('partners'), 'partners', 'Добавить')
        flash('Контрагент «%s» добавлен' % data[0], 'success')
        return redirect(url_for('partners'))
    return render_form('Новый контрагент', 'Добавление контрагента', fields,
                       url_for('partner_new'), url_for('partners'), 'partners', 'Добавить')


@app.route('/partners/<int:partner_id>/edit', methods=['GET', 'POST'])
@write_required
def partner_edit(partner_id):
    db = get_db()
    row = db.execute('SELECT * FROM контрагент WHERE код_контрагента = ?', (partner_id,)).fetchone()
    if row is None:
        flash('Контрагент не найден', 'error')
        return redirect(url_for('partners'))
    fields = partner_fields(dict(row))
    action = url_for('partner_edit', partner_id=partner_id)
    if request.method == 'POST':
        data, error = validate_partner(request.form)
        if not error:
            try:
                db.execute('UPDATE контрагент SET наименование=?, инн=?, адрес=?, телефон=?, '
                           'код_типа_контрагента=? WHERE код_контрагента=?', data + (partner_id,))
                log_operation('Контрагент изменён', data[0])
                db.commit()
                flash('Данные контрагента сохранены', 'success')
                return redirect(url_for('partners'))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Редактирование контрагента', row['наименование'], fields, action,
                       url_for('partners'), 'partners')


@app.route('/partners/<int:partner_id>/delete', methods=['POST'])
@write_required
def partner_delete(partner_id):
    db = get_db()
    row = db.execute('SELECT наименование FROM контрагент WHERE код_контрагента = ?', (partner_id,)).fetchone()
    if row is None:
        flash('Контрагент не найден', 'error')
        return redirect(url_for('partners'))
    try:
        db.execute('DELETE FROM контрагент WHERE код_контрагента = ?', (partner_id,))
        log_operation('Контрагент удалён', row['наименование'])
        db.commit()
        flash('Контрагент «%s» удалён' % row['наименование'], 'success')
    except sqlite3.IntegrityError:
        db.rollback()
        flash('Нельзя удалить «%s»: контрагент используется в спецификациях или заказах' % row['наименование'], 'error')
    return redirect(url_for('partners'))


# ---------- Номенклатура и цены ----------

def item_fields(values=None):
    values = values or {}
    price = values.get('цена')
    return [
        field('article', 'Артикул', value=values.get('артикул') or '', maxlength=40),
        field('name', 'Название', required=True, value=values.get('название', ''), maxlength=250),
        field('kind_id', 'Вид номенклатуры', 'select', required=True, value=str(values.get('код_вида', '')),
              options=options_of('SELECT код_вида, название_типа FROM вид_номенклатуры ORDER BY 1')),
        field('unit_id', 'Единица измерения', 'select', required=True, value=str(values.get('код_единицы', '')),
              options=options_of('SELECT код_единицы, название_единицы FROM единица_измерения ORDER BY 1')),
        field('price', 'Цена, ₽ (для материалов и операций)', 'number',
              value=qty_filter(price) if price is not None else '', min='0', step='any'),
    ]


def validate_item(form):
    name = form.get('name', '').strip()
    if not name or not form.get('kind_id') or not form.get('unit_id'):
        return None, 'Заполните все обязательные поля'
    if len(name) > 250:
        return None, 'Название не должно быть длиннее 250 символов'
    db = get_db()
    kind_id, unit_id = parse_int(form.get('kind_id')), parse_int(form.get('unit_id'))
    if not db.execute('SELECT 1 FROM вид_номенклатуры WHERE код_вида = ?', (kind_id,)).fetchone() \
            or not db.execute('SELECT 1 FROM единица_измерения WHERE код_единицы = ?', (unit_id,)).fetchone():
        return None, 'Выберите вид и единицу измерения из списков'
    price = None
    if form.get('price', '').strip():
        price = parse_number(form.get('price'), minimum=0)
        if price is None:
            return None, 'Цена должна быть неотрицательным числом'
    return (clean(form.get('article')), name, kind_id, unit_id, price), None


def save_price(db, item_id, price):
    if price is None:
        db.execute('DELETE FROM цена WHERE код_номенклатуры = ?', (item_id,))
    else:
        db.execute('INSERT INTO цена (код_номенклатуры, значение_цены) VALUES (?, ?) '
                   'ON CONFLICT(код_номенклатуры) DO UPDATE SET значение_цены = excluded.значение_цены',
                   (item_id, price))


@app.route('/items')
@login_required
def items():
    search = request.args.get('search', '').strip()
    kind_id = request.args.get('kind_id', '').strip()
    sql = '''SELECT н.код_номенклатуры, н.артикул, н.название, в.название_типа AS вид,
                    е.название_единицы AS единица, ц.значение_цены AS цена, н.код_вида
             FROM номенклатура н
             JOIN вид_номенклатуры в ON в.код_вида = н.код_вида
             JOIN единица_измерения е ON е.код_единицы = н.код_единицы
             LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры WHERE 1=1'''
    params = []
    if search:
        sql += ' AND (н.название LIKE ? OR н.артикул LIKE ?)'
        params += ['%' + search + '%'] * 2
    if kind_id.isdigit():
        sql += ' AND н.код_вида = ?'
        params.append(int(kind_id))
    rows = get_db().execute(sql + ' ORDER BY н.код_вида, н.название', params).fetchall()
    kinds = options_of('SELECT код_вида, название_типа FROM вид_номенклатуры ORDER BY 1')
    return render_template('items.html', rows=rows, kinds=kinds, search=search, kind_id=kind_id, page='items')


@app.route('/items/new', methods=['GET', 'POST'])
@write_required
def item_new():
    fields = item_fields()
    args = ('Новая позиция номенклатуры', 'Продукция, материал или технологическая операция')
    if request.method == 'POST':
        data, error = validate_item(request.form)
        if not error:
            db = get_db()
            try:
                cur = db.execute('INSERT INTO номенклатура (артикул, название, код_вида, код_единицы) '
                                 'VALUES (?, ?, ?, ?)', data[:4])
                save_price(db, cur.lastrowid, data[4])
                log_operation('Номенклатура добавлена', data[1])
                db.commit()
                flash('Позиция «%s» добавлена' % data[1], 'success')
                return redirect(url_for('items'))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким артикулом или названием')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form(*args, fields, url_for('item_new'), url_for('items'), 'items', 'Добавить')


@app.route('/items/<int:item_id>/edit', methods=['GET', 'POST'])
@write_required
def item_edit(item_id):
    db = get_db()
    row = db.execute('''SELECT н.*, ц.значение_цены AS цена FROM номенклатура н
                        LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры
                        WHERE н.код_номенклатуры = ?''', (item_id,)).fetchone()
    if row is None:
        flash('Позиция не найдена', 'error')
        return redirect(url_for('items'))
    fields = item_fields(dict(row))
    if request.method == 'POST':
        data, error = validate_item(request.form)
        if not error:
            try:
                db.execute('UPDATE номенклатура SET артикул=?, название=?, код_вида=?, код_единицы=? '
                           'WHERE код_номенклатуры=?', data[:4] + (item_id,))
                save_price(db, item_id, data[4])
                log_operation('Номенклатура изменена', data[1])
                db.commit()
                flash('Позиция сохранена', 'success')
                return redirect(url_for('items'))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким артикулом или названием')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Редактирование номенклатуры', row['название'], fields,
                       url_for('item_edit', item_id=item_id), url_for('items'), 'items')


@app.route('/items/<int:item_id>/delete', methods=['POST'])
@write_required
def item_delete(item_id):
    db = get_db()
    row = db.execute('SELECT название FROM номенклатура WHERE код_номенклатуры = ?', (item_id,)).fetchone()
    if row is None:
        flash('Позиция не найдена', 'error')
        return redirect(url_for('items'))
    try:
        db.execute('DELETE FROM номенклатура WHERE код_номенклатуры = ?', (item_id,))
        log_operation('Номенклатура удалена', row['название'])
        db.commit()
        flash('Позиция «%s» удалена' % row['название'], 'success')
    except sqlite3.IntegrityError:
        db.rollback()
        flash('Нельзя удалить «%s»: позиция используется в спецификациях или заказах' % row['название'], 'error')
    return redirect(url_for('items'))


# ---------- Справочники ----------

DICTS = {
    'partner_types': ('тип_контрагента', 'код_типа_контрагента', 'название_типа', 'Типы контрагентов'),
    'units': ('единица_измерения', 'код_единицы', 'название_единицы', 'Единицы измерения'),
    'kinds': ('вид_номенклатуры', 'код_вида', 'название_типа', 'Виды номенклатуры'),
    'divisions': ('подразделение', 'код_подразделения', 'название_подразделения', 'Подразделения'),
}


def dict_or_404(key):
    if key not in DICTS:
        abort(404)
    return DICTS[key]


@app.route('/dicts')
@login_required
def dicts():
    db = get_db()
    data = []
    for key, (table, pk, name_col, title) in DICTS.items():
        rows = db.execute('SELECT %s AS id, %s AS name FROM %s ORDER BY %s' % (pk, name_col, table, pk)).fetchall()
        data.append({'key': key, 'title': title, 'rows': rows})
    return render_template('dicts.html', data=data, active=request.args.get('tab', 'partner_types'), page='dicts')


@app.route('/dicts/<key>/add', methods=['POST'])
@write_required
def dict_add(key):
    table, pk, name_col, title = dict_or_404(key)
    name = request.form.get('name', '').strip()
    if not name or len(name) > 120:
        flash('Введите название (не длиннее 120 символов)', 'error')
    else:
        db = get_db()
        try:
            db.execute('INSERT INTO %s (%s) VALUES (?)' % (table, name_col), (name,))
            log_operation('Справочник «%s»: добавлено' % title, name)
            db.commit()
            flash('Запись «%s» добавлена' % name, 'success')
        except sqlite3.IntegrityError:
            db.rollback()
            flash('Запись «%s» уже существует' % name, 'error')
    return redirect(url_for('dicts', tab=key))


@app.route('/dicts/<key>/<int:row_id>/rename', methods=['POST'])
@write_required
def dict_rename(key, row_id):
    table, pk, name_col, title = dict_or_404(key)
    name = request.form.get('name', '').strip()
    if not name or len(name) > 120:
        flash('Введите название (не длиннее 120 символов)', 'error')
    else:
        db = get_db()
        try:
            db.execute('UPDATE %s SET %s = ? WHERE %s = ?' % (table, name_col, pk), (name, row_id))
            log_operation('Справочник «%s»: переименовано' % title, name)
            db.commit()
            flash('Запись сохранена', 'success')
        except sqlite3.IntegrityError:
            db.rollback()
            flash('Запись «%s» уже существует' % name, 'error')
    return redirect(url_for('dicts', tab=key))


@app.route('/dicts/<key>/<int:row_id>/delete', methods=['POST'])
@write_required
def dict_delete(key, row_id):
    table, pk, name_col, title = dict_or_404(key)
    db = get_db()
    try:
        db.execute('DELETE FROM %s WHERE %s = ?' % (table, pk), (row_id,))
        log_operation('Справочник «%s»: удалено' % title, str(row_id))
        db.commit()
        flash('Запись удалена', 'success')
    except sqlite3.IntegrityError:
        db.rollback()
        flash('Нельзя удалить запись: она используется в других данных', 'error')
    return redirect(url_for('dicts', tab=key))


# ---------- Спецификации ----------

SPEC_COST_SQL = '''
    SELECT с.код_спецификации, п.название AS продукт, к.наименование AS изготовитель,
           COALESCE((SELECT SUM(см.количество * ц.значение_цены) FROM спецификация_материал см
                     JOIN цена ц ON ц.код_номенклатуры = см.код_материала
                     WHERE см.код_спецификации = с.код_спецификации), 0) AS материалы,
           COALESCE((SELECT SUM(со.количество * ц.значение_цены) FROM спецификация_операция со
                     JOIN цена ц ON ц.код_номенклатуры = со.код_операции
                     WHERE со.код_спецификации = с.код_спецификации), 0) AS операции
    FROM спецификация с
    JOIN номенклатура п ON п.код_номенклатуры = с.код_продукции
    JOIN контрагент к ON к.код_контрагента = с.код_изготовителя'''


@app.route('/specs')
@login_required
def specs():
    rows = get_db().execute(SPEC_COST_SQL + ' ORDER BY п.название').fetchall()
    return render_template('specs.html', rows=rows, page='specs')


def partner_options():
    return options_of('''SELECT к.код_контрагента, к.наименование || ' (' || т.название_типа || ')'
                         FROM контрагент к JOIN тип_контрагента т ON т.код_типа_контрагента = к.код_типа_контрагента
                         ORDER BY к.наименование''')


@app.route('/specs/new', methods=['GET', 'POST'])
@write_required
def spec_new():
    products = options_of('''SELECT н.код_номенклатуры, н.название FROM номенклатура н
                             WHERE н.код_вида = ? AND NOT EXISTS
                             (SELECT 1 FROM спецификация с WHERE с.код_продукции = н.код_номенклатуры)
                             ORDER BY н.название''', (KIND_PRODUCT,))
    fields = [field('product_id', 'Продукция (без спецификации)', 'select', required=True, options=products),
              field('maker_id', 'Изготовитель', 'select', required=True, options=partner_options())]
    if not products:
        flash('Нет продукции без спецификации. Сначала добавьте продукцию в номенклатуре', 'error')
        return redirect(url_for('specs'))
    if request.method == 'POST':
        product_id, maker_id = parse_int(request.form.get('product_id')), parse_int(request.form.get('maker_id'))
        valid_product = product_id in [p[0] for p in products]
        valid_maker = maker_id in [m[0] for m in partner_options()]
        if not (valid_product and valid_maker):
            flash('Выберите продукцию и изготовителя из списков', 'error')
            fields = fill_from_form(fields)
        else:
            db = get_db()
            try:
                cur = db.execute('INSERT INTO спецификация (код_продукции, код_изготовителя) VALUES (?, ?)',
                                 (product_id, maker_id))
                log_operation('Спецификация создана', dict(products)[product_id])
                db.commit()
                flash('Спецификация создана. Добавьте материалы и операции', 'success')
                return redirect(url_for('spec_detail', spec_id=cur.lastrowid))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                flash(integrity_message(exc, 'Нарушена связь с другими данными'), 'error')
                fields = fill_from_form(fields)
    return render_form('Новая спецификация', 'Состав изделия: материалы и технологические операции',
                       fields, url_for('spec_new'), url_for('specs'), 'specs', 'Создать')


def load_spec(spec_id):
    return get_db().execute(SPEC_COST_SQL + ' WHERE с.код_спецификации = ?', (spec_id,)).fetchone()


@app.route('/specs/<int:spec_id>')
@login_required
def spec_detail(spec_id):
    db = get_db()
    spec = load_spec(spec_id)
    if spec is None:
        flash('Спецификация не найдена', 'error')
        return redirect(url_for('specs'))
    spec_row = db.execute('SELECT * FROM спецификация WHERE код_спецификации = ?', (spec_id,)).fetchone()
    materials = db.execute('''SELECT н.код_номенклатуры AS id, н.артикул, н.название, е.название_единицы AS единица,
                                     см.количество, ц.значение_цены AS цена
                              FROM спецификация_материал см
                              JOIN номенклатура н ON н.код_номенклатуры = см.код_материала
                              JOIN единица_измерения е ON е.код_единицы = н.код_единицы
                              LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры
                              WHERE см.код_спецификации = ? ORDER BY н.название''', (spec_id,)).fetchall()
    operations = db.execute('''SELECT н.код_номенклатуры AS id, н.артикул, н.название, е.название_единицы AS единица,
                                      со.норма_времени, со.количество, ц.значение_цены AS цена
                               FROM спецификация_операция со
                               JOIN номенклатура н ON н.код_номенклатуры = со.код_операции
                               JOIN единица_измерения е ON е.код_единицы = н.код_единицы
                               LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры
                               WHERE со.код_спецификации = ? ORDER BY н.название''', (spec_id,)).fetchall()
    free_materials = options_of('''SELECT н.код_номенклатуры, н.название FROM номенклатура н
                                   WHERE н.код_вида = ? AND н.код_номенклатуры NOT IN
                                   (SELECT код_материала FROM спецификация_материал WHERE код_спецификации = ?)
                                   ORDER BY н.название''', (KIND_MATERIAL, spec_id))
    free_operations = options_of('''SELECT н.код_номенклатуры, н.название FROM номенклатура н
                                    WHERE н.код_вида = ? AND н.код_номенклатуры NOT IN
                                    (SELECT код_операции FROM спецификация_операция WHERE код_спецификации = ?)
                                    ORDER BY н.название''', (KIND_OPERATION, spec_id))
    return render_template('spec_detail.html', spec=spec, maker_id=spec_row['код_изготовителя'],
                           materials=materials, operations=operations, makers=partner_options(),
                           free_materials=free_materials, free_operations=free_operations,
                           spec_id=spec_id, page='specs')


@app.route('/specs/<int:spec_id>/maker', methods=['POST'])
@write_required
def spec_set_maker(spec_id):
    maker_id = parse_int(request.form.get('maker_id'))
    db = get_db()
    if maker_id not in [m[0] for m in partner_options()]:
        flash('Выберите изготовителя из списка', 'error')
    else:
        db.execute('UPDATE спецификация SET код_изготовителя = ? WHERE код_спецификации = ?', (maker_id, spec_id))
        log_operation('Спецификация: изменён изготовитель', str(spec_id))
        db.commit()
        flash('Изготовитель сохранён', 'success')
    return redirect(url_for('spec_detail', spec_id=spec_id))


@app.route('/specs/<int:spec_id>/delete', methods=['POST'])
@write_required
def spec_delete(spec_id):
    db = get_db()
    spec = load_spec(spec_id)
    if spec is None:
        flash('Спецификация не найдена', 'error')
    else:
        db.execute('DELETE FROM спецификация WHERE код_спецификации = ?', (spec_id,))
        log_operation('Спецификация удалена', spec['продукт'])
        db.commit()
        flash('Спецификация на «%s» удалена' % spec['продукт'], 'success')
    return redirect(url_for('specs'))


@app.route('/specs/<int:spec_id>/material/add', methods=['POST'])
@write_required
def spec_material_add(spec_id):
    item_id = parse_int(request.form.get('item_id'))
    amount = parse_number(request.form.get('quantity'), strictly_positive=True)
    if item_id is None or amount is None:
        flash('Выберите материал и укажите количество больше нуля', 'error')
    else:
        db = get_db()
        ok = db.execute('SELECT 1 FROM номенклатура WHERE код_номенклатуры = ? AND код_вида = ?',
                        (item_id, KIND_MATERIAL)).fetchone()
        if not ok:
            flash('Выберите материал из списка', 'error')
        else:
            try:
                db.execute('INSERT INTO спецификация_материал (код_спецификации, код_материала, количество) '
                           'VALUES (?, ?, ?)', (spec_id, item_id, amount))
                log_operation('Спецификация: добавлен материал', str(item_id))
                db.commit()
                flash('Материал добавлен', 'success')
            except sqlite3.IntegrityError:
                db.rollback()
                flash('Материал уже есть в спецификации', 'error')
    return redirect(url_for('spec_detail', spec_id=spec_id))


@app.route('/specs/<int:spec_id>/material/<int:item_id>/delete', methods=['POST'])
@write_required
def spec_material_delete(spec_id, item_id):
    db = get_db()
    db.execute('DELETE FROM спецификация_материал WHERE код_спецификации = ? AND код_материала = ?',
               (spec_id, item_id))
    log_operation('Спецификация: удалён материал', str(item_id))
    db.commit()
    flash('Материал удалён из спецификации', 'success')
    return redirect(url_for('spec_detail', spec_id=spec_id))


@app.route('/specs/<int:spec_id>/operation/add', methods=['POST'])
@write_required
def spec_operation_add(spec_id):
    item_id = parse_int(request.form.get('item_id'))
    norm = parse_number(request.form.get('norm'), strictly_positive=True)
    amount = parse_number(request.form.get('quantity'), strictly_positive=True)
    if item_id is None or norm is None or amount is None:
        flash('Выберите операцию, укажите норму времени и количество (больше нуля)', 'error')
    else:
        db = get_db()
        ok = db.execute('SELECT 1 FROM номенклатура WHERE код_номенклатуры = ? AND код_вида = ?',
                        (item_id, KIND_OPERATION)).fetchone()
        if not ok:
            flash('Выберите операцию из списка', 'error')
        else:
            try:
                db.execute('INSERT INTO спецификация_операция (код_спецификации, код_операции, норма_времени, '
                           'количество) VALUES (?, ?, ?, ?)', (spec_id, item_id, norm, amount))
                log_operation('Спецификация: добавлена операция', str(item_id))
                db.commit()
                flash('Операция добавлена', 'success')
            except sqlite3.IntegrityError:
                db.rollback()
                flash('Операция уже есть в спецификации', 'error')
    return redirect(url_for('spec_detail', spec_id=spec_id))


@app.route('/specs/<int:spec_id>/operation/<int:item_id>/delete', methods=['POST'])
@write_required
def spec_operation_delete(spec_id, item_id):
    db = get_db()
    db.execute('DELETE FROM спецификация_операция WHERE код_спецификации = ? AND код_операции = ?',
               (spec_id, item_id))
    log_operation('Спецификация: удалена операция', str(item_id))
    db.commit()
    flash('Операция удалена из спецификации', 'success')
    return redirect(url_for('spec_detail', spec_id=spec_id))


# ---------- Заказы покупателей ----------

ORDERS_SQL = '''
    SELECT з.код_заказа_покупателя AS id, з.номер, з.дата_заказа,
           исп.наименование AS исполнитель, зак.наименование AS заказчик,
           (SELECT COUNT(*) FROM строка_заказа_покупателя с
            WHERE с.код_заказа_покупателя = з.код_заказа_покупателя) AS строк,
           COALESCE((SELECT SUM(с.количество * с.цена_продажи - с.скидка) FROM строка_заказа_покупателя с
                     WHERE с.код_заказа_покупателя = з.код_заказа_покупателя), 0) AS сумма,
           COALESCE((SELECT в.полная_стоимость FROM в_стоимость_заказа в
                     WHERE в.код_заказа_покупателя = з.код_заказа_покупателя), 0) AS себестоимость
    FROM заказ_покупателя з
    JOIN контрагент исп ON исп.код_контрагента = з.код_исполнителя
    JOIN контрагент зак ON зак.код_контрагента = з.код_заказчика'''


def next_number(table, column='номер'):
    return (get_db().execute('SELECT COALESCE(MAX(%s), 0) + 1 FROM %s' % (column, table)).fetchone()[0])


def order_fields(values=None):
    values = values or {}
    partners_ = partner_options()
    return [
        field('number', 'Номер', 'number', required=True, value=str(values.get('номер', next_number('заказ_покупателя'))),
              min='1', step='1'),
        field('date', 'Дата заказа', 'date', required=True,
              value=values.get('дата_заказа', datetime.now().strftime(DATE_FORMAT))),
        field('maker_id', 'Исполнитель', 'select', required=True,
              value=str(values.get('код_исполнителя', '')), options=partners_),
        field('customer_id', 'Заказчик', 'select', required=True,
              value=str(values.get('код_заказчика', '')), options=partners_),
    ]


def validate_order(form):
    number = parse_int(form.get('number'))
    date = form.get('date', '').strip()
    maker_id, customer_id = parse_int(form.get('maker_id')), parse_int(form.get('customer_id'))
    if number is None or not date or maker_id is None or customer_id is None:
        return None, 'Заполните все обязательные поля (номер — целое число больше нуля)'
    if not valid_date(date):
        return None, 'Дата должна быть в формате ГГГГ-ММ-ДД'
    known = [p[0] for p in partner_options()]
    if maker_id not in known or customer_id not in known:
        return None, 'Выберите исполнителя и заказчика из списков'
    return (number, date, maker_id, customer_id), None


@app.route('/orders')
@login_required
def orders():
    search = request.args.get('search', '').strip()
    sql, params = ORDERS_SQL + ' WHERE 1=1', []
    if search:
        sql += ' AND (зак.наименование LIKE ? OR исп.наименование LIKE ? OR CAST(з.номер AS TEXT) = ?)'
        params += ['%' + search + '%', '%' + search + '%', search]
    rows = get_db().execute(sql + ' ORDER BY з.дата_заказа DESC, з.номер DESC', params).fetchall()
    return render_template('orders.html', rows=rows, search=search, page='orders')


@app.route('/orders/new', methods=['GET', 'POST'])
@write_required
def order_new():
    fields = order_fields()
    if request.method == 'POST':
        data, error = validate_order(request.form)
        if not error:
            db = get_db()
            try:
                cur = db.execute('INSERT INTO заказ_покупателя (номер, дата_заказа, код_исполнителя, код_заказчика) '
                                 'VALUES (?, ?, ?, ?)', data)
                log_operation('Заказ покупателя создан', '№%s от %s' % (data[0], data[1]))
                db.commit()
                flash('Заказ создан. Добавьте строки заказа', 'success')
                return redirect(url_for('order_detail', order_id=cur.lastrowid))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким номером и датой')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Новый заказ покупателя', 'Заголовок заказа', fields,
                       url_for('order_new'), url_for('orders'), 'orders', 'Создать')


@app.route('/orders/<int:order_id>/edit', methods=['GET', 'POST'])
@write_required
def order_edit(order_id):
    db = get_db()
    row = db.execute('SELECT * FROM заказ_покупателя WHERE код_заказа_покупателя = ?', (order_id,)).fetchone()
    if row is None:
        flash('Заказ не найден', 'error')
        return redirect(url_for('orders'))
    fields = order_fields(dict(row))
    if request.method == 'POST':
        data, error = validate_order(request.form)
        if not error:
            try:
                db.execute('UPDATE заказ_покупателя SET номер=?, дата_заказа=?, код_исполнителя=?, '
                           'код_заказчика=? WHERE код_заказа_покупателя=?', data + (order_id,))
                log_operation('Заказ покупателя изменён', '№%s от %s' % (data[0], data[1]))
                db.commit()
                flash('Заказ сохранён', 'success')
                return redirect(url_for('order_detail', order_id=order_id))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким номером и датой')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Редактирование заказа', '№%s от %s' % (row['номер'], row['дата_заказа']), fields,
                       url_for('order_edit', order_id=order_id), url_for('order_detail', order_id=order_id), 'orders')


@app.route('/orders/<int:order_id>')
@login_required
def order_detail(order_id):
    db = get_db()
    order = db.execute(ORDERS_SQL + ' WHERE з.код_заказа_покупателя = ?', (order_id,)).fetchone()
    if order is None:
        flash('Заказ не найден', 'error')
        return redirect(url_for('orders'))
    lines = db.execute('''SELECT с.номер_строки, п.название AS продукция, с.количество, с.цена_продажи, с.скидка,
                                 с.количество * с.цена_продажи - с.скидка AS сумма,
                                 COALESCE(в.полная_стоимость, 0) AS себестоимость,
                                 EXISTS (SELECT 1 FROM спецификация сп WHERE сп.код_продукции = с.код_продукции) AS есть_спец
                          FROM строка_заказа_покупателя с
                          JOIN номенклатура п ON п.код_номенклатуры = с.код_продукции
                          LEFT JOIN в_стоимость_строки_заказа в ON в.код_заказа_покупателя = с.код_заказа_покупателя
                                                              AND в.номер_строки = с.номер_строки
                          WHERE с.код_заказа_покупателя = ? ORDER BY с.номер_строки''', (order_id,)).fetchall()
    products = options_of('SELECT код_номенклатуры, название FROM номенклатура WHERE код_вида = ? ORDER BY название',
                          (KIND_PRODUCT,))
    return render_template('order_detail.html', order=order, lines=lines, products=products, page='orders')


@app.route('/orders/<int:order_id>/delete', methods=['POST'])
@write_required
def order_delete(order_id):
    db = get_db()
    row = db.execute('SELECT номер, дата_заказа FROM заказ_покупателя WHERE код_заказа_покупателя = ?',
                     (order_id,)).fetchone()
    if row is None:
        flash('Заказ не найден', 'error')
    else:
        db.execute('DELETE FROM заказ_покупателя WHERE код_заказа_покупателя = ?', (order_id,))
        log_operation('Заказ покупателя удалён', '№%s от %s' % (row['номер'], row['дата_заказа']))
        db.commit()
        flash('Заказ №%s удалён' % row['номер'], 'success')
    return redirect(url_for('orders'))


@app.route('/orders/<int:order_id>/lines/add', methods=['POST'])
@write_required
def order_line_add(order_id):
    product_id = parse_int(request.form.get('product_id'))
    amount = parse_number(request.form.get('quantity'), strictly_positive=True)
    price = parse_number(request.form.get('price'), minimum=0)
    discount = parse_number(request.form.get('discount') or '0', minimum=0)
    db = get_db()
    is_product = product_id is not None and db.execute(
        'SELECT 1 FROM номенклатура WHERE код_номенклатуры = ? AND код_вида = ?',
        (product_id, KIND_PRODUCT)).fetchone()
    if not is_product or amount is None or price is None or discount is None:
        flash('Выберите продукцию, укажите количество (больше нуля), цену и скидку (не меньше нуля)', 'error')
    elif discount > amount * price:
        flash('Скидка не может превышать сумму строки', 'error')
    else:
        line_no = db.execute('SELECT COALESCE(MAX(номер_строки), 0) + 1 FROM строка_заказа_покупателя '
                             'WHERE код_заказа_покупателя = ?', (order_id,)).fetchone()[0]
        db.execute('INSERT INTO строка_заказа_покупателя (код_заказа_покупателя, номер_строки, код_продукции, '
                   'количество, цена_продажи, скидка) VALUES (?, ?, ?, ?, ?, ?)',
                   (order_id, line_no, product_id, amount, price, discount))
        log_operation('Заказ покупателя: добавлена строка', 'заказ %s, строка %s' % (order_id, line_no))
        db.commit()
        flash('Строка добавлена', 'success')
    return redirect(url_for('order_detail', order_id=order_id))


@app.route('/orders/<int:order_id>/lines/<int:line_no>/delete', methods=['POST'])
@write_required
def order_line_delete(order_id, line_no):
    db = get_db()
    db.execute('DELETE FROM строка_заказа_покупателя WHERE код_заказа_покупателя = ? AND номер_строки = ?',
               (order_id, line_no))
    log_operation('Заказ покупателя: удалена строка', 'заказ %s, строка %s' % (order_id, line_no))
    db.commit()
    flash('Строка удалена', 'success')
    return redirect(url_for('order_detail', order_id=order_id))


# ---------- Заказы на производство ----------

PRODUCTION_SQL = '''
    SELECT з.код_заказа_на_производство AS id, з.номер, з.дата_запуска, п.название_подразделения AS подразделение,
           (SELECT COUNT(*) FROM строка_заказа_на_производство с
            WHERE с.код_заказа_на_производство = з.код_заказа_на_производство) AS строк,
           COALESCE((SELECT SUM(с.количество) FROM строка_заказа_на_производство с
                     WHERE с.код_заказа_на_производство = з.код_заказа_на_производство), 0) AS всего
    FROM заказ_на_производство з
    JOIN подразделение п ON п.код_подразделения = з.код_подразделения'''


def production_fields(values=None):
    values = values or {}
    return [
        field('number', 'Номер', 'number', required=True,
              value=str(values.get('номер', next_number('заказ_на_производство'))), min='1', step='1'),
        field('date', 'Дата запуска', 'date', required=True,
              value=values.get('дата_запуска', datetime.now().strftime(DATE_FORMAT))),
        field('division_id', 'Подразделение', 'select', required=True,
              value=str(values.get('код_подразделения', '')),
              options=options_of('SELECT код_подразделения, название_подразделения FROM подразделение ORDER BY 2')),
    ]


def validate_production(form):
    number, division_id = parse_int(form.get('number')), parse_int(form.get('division_id'))
    date = form.get('date', '').strip()
    if number is None or not date or division_id is None:
        return None, 'Заполните все обязательные поля (номер — целое число больше нуля)'
    if not valid_date(date):
        return None, 'Дата должна быть в формате ГГГГ-ММ-ДД'
    if not get_db().execute('SELECT 1 FROM подразделение WHERE код_подразделения = ?', (division_id,)).fetchone():
        return None, 'Выберите подразделение из списка'
    return (number, date, division_id), None


@app.route('/production')
@login_required
def production():
    rows = get_db().execute(PRODUCTION_SQL + ' ORDER BY з.дата_запуска DESC, з.номер DESC').fetchall()
    return render_template('production.html', rows=rows, page='production')


@app.route('/production/new', methods=['GET', 'POST'])
@write_required
def production_new():
    fields = production_fields()
    if request.method == 'POST':
        data, error = validate_production(request.form)
        if not error:
            db = get_db()
            try:
                cur = db.execute('INSERT INTO заказ_на_производство (номер, дата_запуска, код_подразделения) '
                                 'VALUES (?, ?, ?)', data)
                log_operation('Заказ на производство создан', '№%s от %s' % (data[0], data[1]))
                db.commit()
                flash('Заказ на производство создан. Добавьте продукцию', 'success')
                return redirect(url_for('production_detail', order_id=cur.lastrowid))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким номером и датой')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Новый заказ на производство', 'Запуск изделий в производство', fields,
                       url_for('production_new'), url_for('production'), 'production', 'Создать')


@app.route('/production/<int:order_id>/edit', methods=['GET', 'POST'])
@write_required
def production_edit(order_id):
    db = get_db()
    row = db.execute('SELECT * FROM заказ_на_производство WHERE код_заказа_на_производство = ?',
                     (order_id,)).fetchone()
    if row is None:
        flash('Заказ не найден', 'error')
        return redirect(url_for('production'))
    fields = production_fields(dict(row))
    if request.method == 'POST':
        data, error = validate_production(request.form)
        if not error:
            try:
                db.execute('UPDATE заказ_на_производство SET номер=?, дата_запуска=?, код_подразделения=? '
                           'WHERE код_заказа_на_производство=?', data + (order_id,))
                log_operation('Заказ на производство изменён', '№%s от %s' % (data[0], data[1]))
                db.commit()
                flash('Заказ сохранён', 'success')
                return redirect(url_for('production_detail', order_id=order_id))
            except sqlite3.IntegrityError as exc:
                db.rollback()
                error = integrity_message(exc, 'Нарушена связь с другими данными').replace(
                    'такими данными', 'таким номером и датой')
        flash(error, 'error')
        fields = fill_from_form(fields)
    return render_form('Редактирование заказа на производство', '№%s от %s' % (row['номер'], row['дата_запуска']),
                       fields, url_for('production_edit', order_id=order_id),
                       url_for('production_detail', order_id=order_id), 'production')


@app.route('/production/<int:order_id>')
@login_required
def production_detail(order_id):
    db = get_db()
    order = db.execute(PRODUCTION_SQL + ' WHERE з.код_заказа_на_производство = ?', (order_id,)).fetchone()
    if order is None:
        flash('Заказ не найден', 'error')
        return redirect(url_for('production'))
    lines = db.execute('''SELECT с.номер_строки, п.название AS продукция, с.количество,
                                 EXISTS (SELECT 1 FROM спецификация сп WHERE сп.код_продукции = с.код_продукции) AS есть_спец
                          FROM строка_заказа_на_производство с
                          JOIN номенклатура п ON п.код_номенклатуры = с.код_продукции
                          WHERE с.код_заказа_на_производство = ? ORDER BY с.номер_строки''', (order_id,)).fetchall()
    needs = db.execute(MATERIAL_NEEDS_SQL + ' WHERE л.код_заказа_на_производство = ? '
                       'GROUP BY н.код_номенклатуры ORDER BY н.название', (order_id,)).fetchall()
    hours = db.execute('''SELECT COALESCE(SUM(л.количество * со.норма_времени * со.количество), 0)
                          FROM строка_заказа_на_производство л
                          JOIN спецификация с ON с.код_продукции = л.код_продукции
                          JOIN спецификация_операция со ON со.код_спецификации = с.код_спецификации
                          WHERE л.код_заказа_на_производство = ?''', (order_id,)).fetchone()[0]
    products = options_of('SELECT код_номенклатуры, название FROM номенклатура WHERE код_вида = ? ORDER BY название',
                          (KIND_PRODUCT,))
    return render_template('production_detail.html', order=order, lines=lines, needs=needs, hours=hours,
                           products=products, page='production')


MATERIAL_NEEDS_SQL = '''
    SELECT н.артикул, н.название, е.название_единицы AS единица,
           SUM(л.количество * см.количество) AS потребность, ц.значение_цены AS цена
    FROM строка_заказа_на_производство л
    JOIN спецификация с ON с.код_продукции = л.код_продукции
    JOIN спецификация_материал см ON см.код_спецификации = с.код_спецификации
    JOIN номенклатура н ON н.код_номенклатуры = см.код_материала
    JOIN единица_измерения е ON е.код_единицы = н.код_единицы
    LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры'''


@app.route('/production/<int:order_id>/delete', methods=['POST'])
@write_required
def production_delete(order_id):
    db = get_db()
    row = db.execute('SELECT номер, дата_запуска FROM заказ_на_производство WHERE код_заказа_на_производство = ?',
                     (order_id,)).fetchone()
    if row is None:
        flash('Заказ не найден', 'error')
    else:
        db.execute('DELETE FROM заказ_на_производство WHERE код_заказа_на_производство = ?', (order_id,))
        log_operation('Заказ на производство удалён', '№%s от %s' % (row['номер'], row['дата_запуска']))
        db.commit()
        flash('Заказ на производство №%s удалён' % row['номер'], 'success')
    return redirect(url_for('production'))


@app.route('/production/<int:order_id>/lines/add', methods=['POST'])
@write_required
def production_line_add(order_id):
    product_id = parse_int(request.form.get('product_id'))
    amount = parse_number(request.form.get('quantity'), strictly_positive=True)
    db = get_db()
    is_product = product_id is not None and db.execute(
        'SELECT 1 FROM номенклатура WHERE код_номенклатуры = ? AND код_вида = ?',
        (product_id, KIND_PRODUCT)).fetchone()
    if not is_product or amount is None:
        flash('Выберите продукцию и укажите количество больше нуля', 'error')
    else:
        line_no = db.execute('SELECT COALESCE(MAX(номер_строки), 0) + 1 FROM строка_заказа_на_производство '
                             'WHERE код_заказа_на_производство = ?', (order_id,)).fetchone()[0]
        db.execute('INSERT INTO строка_заказа_на_производство (код_заказа_на_производство, номер_строки, '
                   'код_продукции, количество) VALUES (?, ?, ?, ?)', (order_id, line_no, product_id, amount))
        log_operation('Заказ на производство: добавлена строка', 'заказ %s, строка %s' % (order_id, line_no))
        db.commit()
        flash('Строка добавлена', 'success')
    return redirect(url_for('production_detail', order_id=order_id))


@app.route('/production/<int:order_id>/lines/<int:line_no>/delete', methods=['POST'])
@write_required
def production_line_delete(order_id, line_no):
    db = get_db()
    db.execute('DELETE FROM строка_заказа_на_производство WHERE код_заказа_на_производство = ? AND номер_строки = ?',
               (order_id, line_no))
    log_operation('Заказ на производство: удалена строка', 'заказ %s, строка %s' % (order_id, line_no))
    db.commit()
    flash('Строка удалена', 'success')
    return redirect(url_for('production_detail', order_id=order_id))


# ---------- Отчёты ----------

@app.route('/reports')
@login_required
def reports():
    rows = get_db().execute('SELECT * FROM запрос_полная_стоимость_заказа ORDER BY дата_заказа DESC, номер_заказа DESC').fetchall()
    return render_template('reports.html', rows=rows, page='reports')


def csv_response(filename, header, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=';', quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    for row in rows:
        writer.writerow(['' if v is None else v for v in tuple(row)])
    return Response('\ufeff' + buffer.getvalue(), mimetype='text/csv; charset=utf-8',
                    headers={'Content-Disposition': 'attachment; filename=%s' % filename})


@app.route('/reports/export/<report_type>')
@login_required
def export_report(report_type):
    db = get_db()
    if report_type == 'orders_cost':
        return csv_response('report_orders_cost.csv',
                            ['Номер заказа', 'Дата', 'Заказчик', 'Полная стоимость'],
                            db.execute('SELECT * FROM запрос_полная_стоимость_заказа '
                                       'ORDER BY дата_заказа, номер_заказа').fetchall())
    if report_type == 'items':
        return csv_response('report_items.csv', ['Артикул', 'Название', 'Вид', 'Ед. изм.', 'Цена'],
                            db.execute('''SELECT н.артикул, н.название, в.название_типа, е.название_единицы, ц.значение_цены
                                          FROM номенклатура н
                                          JOIN вид_номенклатуры в ON в.код_вида = н.код_вида
                                          JOIN единица_измерения е ON е.код_единицы = н.код_единицы
                                          LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры
                                          ORDER BY н.код_вида, н.название''').fetchall())
    if report_type == 'specs':
        return csv_response('report_specs.csv',
                            ['Продукция', 'Изготовитель', 'Материалы на ед.', 'Операции на ед.', 'Итого на ед.'],
                            [(r['продукт'], r['изготовитель'], round(r['материалы'], 2), round(r['операции'], 2),
                              round(r['материалы'] + r['операции'], 2))
                             for r in db.execute(SPEC_COST_SQL + ' ORDER BY п.название').fetchall()])
    if report_type == 'materials':
        return csv_response('report_materials.csv',
                            ['Заказ на производство', 'Дата запуска', 'Материал', 'Ед. изм.', 'Потребность', 'Цена', 'Сумма'],
                            db.execute('''SELECT з.номер, з.дата_запуска, н.название, е.название_единицы,
                                                 SUM(л.количество * см.количество), ц.значение_цены,
                                                 ROUND(SUM(л.количество * см.количество) * COALESCE(ц.значение_цены, 0), 2)
                                          FROM заказ_на_производство з
                                          JOIN строка_заказа_на_производство л ON л.код_заказа_на_производство = з.код_заказа_на_производство
                                          JOIN спецификация с ON с.код_продукции = л.код_продукции
                                          JOIN спецификация_материал см ON см.код_спецификации = с.код_спецификации
                                          JOIN номенклатура н ON н.код_номенклатуры = см.код_материала
                                          JOIN единица_измерения е ON е.код_единицы = н.код_единицы
                                          LEFT JOIN цена ц ON ц.код_номенклатуры = н.код_номенклатуры
                                          GROUP BY з.код_заказа_на_производство, н.код_номенклатуры
                                          ORDER BY з.дата_запуска, з.номер, н.название''').fetchall())
    flash('Неизвестный тип отчёта', 'error')
    return redirect(url_for('reports'))


# ---------- Администрирование ----------

@app.route('/admin')
@admin_required
def admin():
    users = get_db().execute('SELECT * FROM users ORDER BY login').fetchall()
    return render_template('admin.html', users=users, page='admin')


@app.route('/admin/unblock/<int:user_id>', methods=['POST'])
@admin_required
def unblock_user(user_id):
    db = get_db()
    db.execute('UPDATE users SET is_blocked = 0, failed_attempts = 0, unblocked_at = ? WHERE id = ?',
               (datetime.now().strftime(DATETIME_FORMAT), user_id))
    db.commit()
    flash('Пользователь разблокирован', 'success')
    return redirect(url_for('admin'))


@app.route('/admin/reset_attempts/<int:user_id>', methods=['POST'])
@admin_required
def reset_attempts(user_id):
    db = get_db()
    db.execute('UPDATE users SET failed_attempts = 0 WHERE id = ?', (user_id,))
    db.commit()
    flash('Счётчик попыток сброшен', 'success')
    return redirect(url_for('admin'))


def validate_user_form(login_name, role, password, password_required):
    if not login_name or (password_required and not password):
        return 'Заполните все обязательные поля'
    if len(login_name) > MAX_LOGIN_LENGTH:
        return 'Логин не должен быть длиннее %d символов' % MAX_LOGIN_LENGTH
    if role not in USER_ROLES:
        return 'Выберите роль из списка'
    if password and len(password) < MIN_PASSWORD_LENGTH:
        return 'Пароль должен содержать не менее %d символов' % MIN_PASSWORD_LENGTH
    return None


@app.route('/admin/add_user', methods=['GET', 'POST'])
@admin_required
def add_user():
    form = {'login': '', 'role': 'user'}
    if request.method == 'POST':
        login_name = request.form.get('login', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', 'user')
        form = {'login': login_name, 'role': role}

        error = validate_user_form(login_name, role, password, True)
        if error:
            flash(error, 'error')
            return render_template('add_user.html', form=form, page='add_user')

        db = get_db()
        if db.execute('SELECT id FROM users WHERE login = ?', (login_name,)).fetchone():
            flash('Пользователь с логином «%s» уже существует' % login_name, 'error')
            return render_template('add_user.html', form=form, page='add_user')

        db.execute('INSERT INTO users (login, password_hash, role, first_login) VALUES (?, ?, ?, 1)',
                   (login_name, generate_password_hash(password), role))
        db.commit()
        flash('Пользователь «%s» создан. При первом входе он обязан сменить пароль' % login_name, 'success')
        return redirect(url_for('admin'))

    return render_template('add_user.html', form=form, page='add_user')


@app.route('/admin/edit_user/<int:user_id>', methods=['GET', 'POST'])
@admin_required
def edit_user(user_id):
    db = get_db()
    user = db.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if user is None:
        flash('Пользователь не найден', 'error')
        return redirect(url_for('admin'))

    if request.method == 'POST':
        login_name = request.form.get('login', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', user['role'])
        is_blocked = 1 if request.form.get('is_blocked') else 0
        form = {'login': login_name, 'role': role, 'is_blocked': is_blocked}

        error = validate_user_form(login_name, role, password, False)
        if error:
            flash(error, 'error')
            return render_template('edit_user.html', user=user, form=form, page='admin')

        if db.execute('SELECT id FROM users WHERE login = ? AND id != ?', (login_name, user_id)).fetchone():
            flash('Пользователь с логином «%s» уже существует' % login_name, 'error')
            return render_template('edit_user.html', user=user, form=form, page='admin')

        if user_id == session['user_id'] and (role != 'admin' or is_blocked):
            flash('Нельзя снять с себя права администратора или заблокировать себя', 'error')
            return render_template('edit_user.html', user=user, form=form, page='admin')

        db.execute(
            'UPDATE users SET login = ?, role = ?, is_blocked = ?, '
            'failed_attempts = CASE WHEN ? = 0 THEN 0 ELSE failed_attempts END, '
            'unblocked_at = CASE WHEN ? = 0 AND is_blocked = 1 THEN ? ELSE unblocked_at END WHERE id = ?',
            (login_name, role, is_blocked, is_blocked, is_blocked,
             datetime.now().strftime(DATETIME_FORMAT), user_id))
        if password:
            db.execute('UPDATE users SET password_hash = ?, first_login = 1 WHERE id = ?',
                       (generate_password_hash(password), user_id))
        db.commit()
        if user_id == session['user_id']:
            session['login'] = login_name
        flash('Данные пользователя «%s» сохранены' % login_name, 'success')
        return redirect(url_for('admin'))

    form = {'login': user['login'], 'role': user['role'], 'is_blocked': user['is_blocked']}
    return render_template('edit_user.html', user=user, form=form, page='admin')


# ---------- Запуск ----------

if __name__ == '__main__':
    init_db()
    print('=' * 60)
    print('МебельУчёт — учёт мебельного производства')
    print('Адрес: http://127.0.0.1:5050')
    print('Администратор: логин admin, пароль admin123')
    print('=' * 60)
    app.run(debug=False, host='127.0.0.1', port=5080)
