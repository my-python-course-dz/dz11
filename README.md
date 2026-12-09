# Анализ подозрительных событий BOTS v1

Скрипт анализирует выгрузку логов **BOTS v1** (JSON-массив событий) и строит
сводную визуализацию: топ-10 опасных событий WinEventLog и топ-10
подозрительных DNS-запросов.

Файл-источник данных строго задан в коде переменной `INPUT_JSON`.

DNS-события в наборе бывают двух видов:
- обычный запрос — домен берётся из поля `QueryName` (или из `body` как fallback);
- событие beaconing — вида `"DNS beaconing suspected for c2.maliciousdomain.com"`,
  домен извлекается регуляркой из `body`.

«Подозрительность» DNS определяется **белым списком**: всё, что не входит
в `ALLOWED_DOMAINS`, считается потенциально опасным. События beaconing
попадают в отчёт всегда, даже если домен случайно оказался в белом списке.

## Содержание

- [Требования](#требования)
- [Установка](#установка)
- [Запуск](#запуск)

## Требования

- Python 3.9+
- Зависимости из [`requirements.txt`](requirements.txt)

## Установка

```bash
python -m venv .venv
source .venv/bin/activate        # Linux / macOS
# .venv\Scripts\activate         # Windows

pip install -r requirements.txt
```

## Запуск

```
python main.py
```
