"""Автотесты ИС «ТехПаспорт»: 14 сценариев."""
import os, re, sqlite3, tempfile, shutil
tmp = tempfile.mkdtemp()
os.environ["TP_DB"] = os.path.join(tmp, "t.db")
os.environ["TP_BACKUPS"] = os.path.join(tmp, "b")
import app as A

results = []
def check(name, cond):
    results.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL"), name)

def client():
    c = A.app.test_client()
    return c

def token(c, url="/login"):
    r = c.get(url)
    return re.search(r'name="_csrf" value="([0-9a-f]+)"', r.get_data(as_text=True)).group(1)

def login(login_, pw):
    c = client()
    t = token(c)
    r = c.post("/login", data={"login": login_, "password": pw, "_csrf": t}, follow_redirects=False)
    return c, r

# 1 вход
c, r = login("admin", "admin123"); check("1. Вход администратора с верным паролем", r.status_code == 302)
c2, r = login("admin", "bad"); check("2. Отказ при неверном пароле", r.status_code == 200 and "Неверный" in r.get_data(as_text=True))
# 3 пароли хэшированы
db = sqlite3.connect(os.environ["TP_DB"])
h = db.execute("select pw_hash from users where login='admin'").fetchone()[0]
check("3. Пароль хранится в виде хэша PBKDF2/scrypt", "admin123" not in h and ("pbkdf2" in h or "scrypt" in h))
# 4 csrf
r = c.post("/devices/1/status", data={"status": "stored"}); check("4. POST без CSRF-токена отклоняется (400)", r.status_code == 400)
# 5 роли
cu, _ = login("user", "user123")
check("5. Сотрудник не имеет доступа к резервным копиям (403)", cu.get("/backup").status_code == 403)
check("6. Сотрудник не может добавлять технику (403)", cu.get("/devices/new").status_code == 403)
# 7 регистрация
cg = client(); t = token(cg, "/register")
r = cg.post("/register", data={"full_name": "Тестов Тест Тестович", "login": "tester", "password": "secret1", "password2": "secret1", "_csrf": t})
role = db.execute("select role from users where login='tester'").fetchone()
check("7. Регистрация создаёт пользователя с ролью «Сотрудник»", role and role[0] == "employee")
# 8 дубликат инв. номера
t = token(c, "/devices/new")
form = {"inv_no": "ТЭ-9999-0001", "title": "Тестовый ноутбук", "status": "in_use", "price": "1000", "_csrf": t}
r1 = c.post("/devices/new", data=form, follow_redirects=False)
r2 = c.post("/devices/new", data=form, follow_redirects=True)
check("8. Добавление техники и запрет дубликата инвентарного номера", r1.status_code == 302 and "уже существует" in r2.get_data(as_text=True))
# 9 отрицательная цена
form2 = dict(form, inv_no="ТЭ-9999-0002", price="-5")
r = c.post("/devices/new", data=form2, follow_redirects=True)
check("9. Отрицательная стоимость не принимается", "неотрицательным" in r.get_data(as_text=True))
# 10 поиск
r = c.get("/devices?q=epson"); body = r.get_data(as_text=True)
r = c.get("/devices?q=ПРОЕКТОР"); body2 = r.get_data(as_text=True)
check("10. Поиск без учёта регистра (латиница и кириллица)", "Epson" in body and "Kyocera" not in body and "ViewSonic" in body2)
# 11 заявка и статус
t = token(cu, "/tickets/new")
did = db.execute("select id from devices where model like 'HP Z2%'").fetchone()[0]
cu.post("/tickets/new", data={"device_id": did, "priority": "high", "problem": "Не загружается система", "_csrf": t})
tid = db.execute("select max(id) from tickets").fetchone()[0]
t = token(c, "/tickets")
c.post(f"/tickets/{tid}/update", data={"status": "in_progress", "reply": "Принято", "_csrf": t})
st1 = db.execute("select status from devices where id=?", (did,)).fetchone()[0]
c.post(f"/tickets/{tid}/update", data={"status": "done", "reply": "Исправлено", "_csrf": t})
st2 = db.execute("select status from devices where id=?", (did,)).fetchone()[0]
check("11. Заявка: «В работе» → техника «На ремонте», «Выполнена» → «В эксплуатации»", st1 == "in_repair" and st2 == "in_use")
# 12 резервная копия
t = token(c, "/backup")
c.post("/backup/create", data={"_csrf": t})
check("12. Создание резервной копии", any(f.endswith(".db") for f in os.listdir(os.environ["TP_BACKUPS"])))
# 13 восстановление
name = [f for f in os.listdir(os.environ["TP_BACKUPS"])][0]
n0 = db.execute("select count(*) from devices").fetchone()[0]
t = token(c, "/devices/new")
c.post("/devices/new", data=dict(form, inv_no="ТЭ-9999-0003", _csrf=t))
c.post(f"/backup/restore/{name}", data={"_csrf": t})
db2 = sqlite3.connect(os.environ["TP_DB"]); n1 = db2.execute("select count(*) from devices").fetchone()[0]
check("13. Восстановление из копии возвращает прежнее число записей", n1 == n0)
# 14 целостность и CSV
c, _ = login("admin", "admin123"); t = token(c, "/backup")
r = c.post("/backup/check", data={"_csrf": t}, follow_redirects=True)
check("14. Проверка целостности БД: ошибок не найдено", "ошибок не найдено" in r.get_data(as_text=True))
r = c.get("/devices/export.csv")
check("15. Экспорт CSV (UTF-8, разделитель «;»)", r.status_code == 200 and b"\xef\xbb\xbf" in r.data[:3] and b";" in r.data)
ok = sum(1 for _, v in results if v)
print(f"\nИтого: {ok} из {len(results)}")
shutil.rmtree(tmp, ignore_errors=True)
