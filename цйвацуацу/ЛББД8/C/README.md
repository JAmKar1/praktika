# ТехПаспорт — учёт техники в техникуме

Flask + SQLite. Запуск: `pip install -r requirements.txt`, затем `python app.py`
(Windows: двойной щелчок по `start.bat`, Linux: `./run.sh`). Адрес: http://127.0.0.1:5000

Демонстрационные учётные записи: admin / admin123, tech / tech123, user / user123 (смените пароли!).

* `app.py` — маршруты и логика; `seed.py` — начальные данные; `templates/`, `static/` — интерфейс
* `data/techpassport.db` — база данных (создаётся автоматически); `backups/` — резервные копии
* `test_app.py` — 15 автоматических тестов (`python test_app.py`)
