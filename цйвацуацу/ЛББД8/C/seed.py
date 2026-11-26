"""Начальные данные для ИС «ТехПаспорт»."""
import random
import sqlite3
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash

USERS = [
    ("admin", "Орлов Павел Сергеевич", "admin123", "admin"),
    ("tech", "Назаров Игорь Максимович", "tech123", "technician"),
    ("user", "Белова Ирина Викторовна", "user123", "employee"),
    ("kuznetsov", "Кузнецов Андрей Петрович", "user123", "employee"),
    ("smirnova", "Смирнова Ольга Николаевна", "user123", "employee"),
    ("volkov", "Волков Дмитрий Алексеевич", "user123", "employee"),
]
CATS = ["Компьютер", "Ноутбук", "Монитор", "Проектор", "Принтер / МФУ",
        "Интерактивная доска", "Сетевое оборудование", "Источник питания"]
ROOMS = [("101", "Кабинет информатики №1"), ("102", "Кабинет информатики №2"),
         ("214", "Лаборатория программирования"), ("118", "Преподавательская"),
         ("Б-1", "Библиотека"), ("АЗ", "Актовый зал"), ("С-1", "Серверная"),
         ("301", "Бухгалтерия"), ("Скл", "Склад техники")]
# (категория, наименование, модель, кабинет, цена, год, статус)
ITEMS = [
    ("Компьютер", "Системный блок", "Pegatron IPM-H61", "101", 41500, 2021, "in_use", 12),
    ("Монитор", "Монитор 23.8\"", "Samsung S24R350", "101", 11900, 2021, "in_use", 12),
    ("Компьютер", "Системный блок", "DEPO Neos 460", "102", 47800, 2022, "in_use", 8),
    ("Монитор", "Монитор 24\"", "AOC 24B2XH", "102", 10400, 2022, "in_use", 8),
    ("Компьютер", "Рабочая станция", "HP Z2 Tower G9", "214", 96500, 2023, "in_use", 4),
    ("Ноутбук", "Ноутбук 15.6\"", "Lenovo IdeaPad 3", "118", 52300, 2023, "in_use", 3),
    ("Ноутбук", "Ноутбук 14\"", "ASUS VivoBook 14", "301", 49900, 2022, "in_use", 2),
    ("Проектор", "Мультимедиа-проектор", "Epson EB-X49", "101", 38600, 2020, "in_use", 1),
    ("Проектор", "Мультимедиа-проектор", "ViewSonic PA503S", "АЗ", 29700, 2019, "in_use", 1),
    ("Принтер / МФУ", "МФУ лазерное", "Kyocera M2040dn", "301", 31200, 2021, "in_use", 1),
    ("Принтер / МФУ", "Принтер лазерный", "HP LaserJet Pro M404", "118", 22800, 2022, "in_use", 1),
    ("Интерактивная доска", "Интерактивная доска", "SMART Board SB480", "102", 118000, 2018, "in_use", 1),
    ("Сетевое оборудование", "Коммутатор 24 порта", "TP-Link TL-SG1024D", "С-1", 7900, 2022, "in_use", 2),
    ("Сетевое оборудование", "Маршрутизатор", "MikroTik RB4011", "С-1", 21400, 2023, "in_use", 1),
    ("Источник питания", "ИБП", "APC Back-UPS 1400", "С-1", 14900, 2021, "in_use", 2),
    ("Компьютер", "Системный блок", "Aquarius Pro P30", "Б-1", 36400, 2020, "stored", 2),
    ("Монитор", "Монитор 19\"", "LG 19M38A", "Скл", 5200, 2015, "written_off", 3),
]


def fill(path):
    random.seed(26)
    con = sqlite3.connect(path)
    con.execute("PRAGMA foreign_keys=ON")
    now = datetime(2026, 9, 1, 9, 0)
    for login, name, pw, role in USERS:
        con.execute("INSERT INTO users(login,full_name,pw_hash,role,created_at) VALUES(?,?,?,?,?)",
                    (login, name, generate_password_hash(pw), role, now.strftime("%Y-%m-%d %H:%M:%S")))
    for c in CATS:
        con.execute("INSERT INTO categories(title) VALUES(?)", (c,))
    for code, title in ROOMS:
        con.execute("INSERT INTO rooms(code,title) VALUES(?,?)", (code, title))
    cat_id = {r[1]: r[0] for r in con.execute("SELECT id,title FROM categories")}
    room_id = {r[1]: r[0] for r in con.execute("SELECT id,code FROM rooms")}
    holders = {"101": 3, "102": 4, "214": 5, "118": 3, "301": 6, "Б-1": 5, "АЗ": 4, "С-1": 2, "Скл": 2}
    n = 0
    for cat, title, model, room, price, year, st, qty in ITEMS:
        for i in range(qty):
            n += 1
            inv = f"ТЭ-{year}-{n:04d}"
            serial = f"{model[:2].upper()}{random.randint(10**7, 10**8 - 1)}"
            bought = f"{year}-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}"
            con.execute("""INSERT INTO devices(inv_no,title,category_id,room_id,holder_id,model,serial,
                           status,bought_on,price) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                        (inv, title, cat_id[cat], room_id[room], holders[room], model, serial, st,
                         bought, float(price)))
            did = con.lastrowid if hasattr(con, "lastrowid") else None
            did = con.execute("SELECT last_insert_rowid()").fetchone()[0]
            con.execute("INSERT INTO device_history(device_id,user_id,action,details,at) VALUES(?,?,?,?,?)",
                        (did, 1, "Постановка на учёт", f"Инв. № {inv}", now.strftime("%Y-%m-%d %H:%M:%S")))
    # заявки
    def dev(inv_part):
        return con.execute("SELECT id FROM devices WHERE model LIKE ? ORDER BY id LIMIT 1", (inv_part,)).fetchone()[0]
    T = [
        (dev("Epson%"), 3, "high", "done", "Проектор не включается, мигает индикатор лампы", "Заменена лампа, проектор исправен", 5),
        (dev("Kyocera%"), 5, "normal", "in_progress", "Замятие бумаги, на копиях тёмные полосы", "Заказан барабан, ожидаем поставку", 2),
        (dev("SMART%"), 4, "high", "in_progress", "Перестала откликаться на касания в правой части доски", "Выполняется калибровка и проверка кабеля", 1),
        (dev("Lenovo%"), 3, "low", "new", "Ноутбук быстро разряжается, прошу проверить батарею", None, 0),
        (dev("DEPO%"), 4, "normal", "new", "Компьютер самопроизвольно перезагружается во время занятий", None, 0),
        (dev("APC%"), 6, "normal", "rejected", "ИБП пищит при включении", "Звук является штатным сигналом самотестирования", 8),
    ]
    for i, (d, a, pr, st, prob, rep, days) in enumerate(T):
        created = (now + timedelta(days=15 + i * 3)).strftime("%Y-%m-%d %H:%M:%S")
        closed = (now + timedelta(days=17 + i * 3)).strftime("%Y-%m-%d %H:%M:%S") if st in ("done", "rejected") else None
        con.execute("""INSERT INTO tickets(device_id,author_id,executor_id,priority,status,problem,reply,created_at,closed_at)
                       VALUES(?,?,?,?,?,?,?,?,?)""", (d, a, 2 if st != "new" else None, pr, st, prob, rep, created, closed))
        con.execute("INSERT INTO device_history(device_id,user_id,action,details,at) VALUES(?,?,?,?,?)",
                    (d, a, "Заявка на ремонт", prob[:80], created))
        if st == "in_progress":
            con.execute("UPDATE devices SET status='in_repair' WHERE id=?", (d,))
    con.commit()
    con.close()
