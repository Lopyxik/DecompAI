# Установка и запуск DecompAI

Команды выполняются из корня проекта в терминале macOS или Ubuntu

## 1. Установите Python и локальный сервер PostgreSQL

**macOS с Homebrew**

```sh
brew install python@3.12 postgresql@16
brew services start postgresql@16
export PATH="$(brew --prefix postgresql@16)/bin:$PATH"
```

В свежей установке Homebrew роль администратора PostgreSQL обычно совпадает с именем пользователя macOS. Проверьте подключение и задайте этой роли пароль для приложения.

```sh
psql -d postgres -c 'SELECT current_user'
psql -d postgres -c '\password'
```

**Ubuntu 24.04**, в том числе в WSL

```sh
sudo apt update
sudo apt install python3.12 python3.12-venv python3.12-dev build-essential postgresql postgresql-client
sudo service postgresql start
sudo -u postgres psql -c '\password postgres'
```

Если PostgreSQL уже настроен, используйте существующую роль с правом создавать базы и её пароль.

## 2. Подготовьте проект и данные

Скачайте репозиторий или распакуйте его архив. Перейдите в каталог с `pyproject.toml`. Для сборки базы с нуля в нём нужны три источника. Если они уже есть в вашей копии проекта, переходите к шагу 3.

- `rules/` — каталог правил YARA с исходной структурой вложенных папок.
- `full_sha256.txt` — выгрузка SHA-256 MalwareBazaar.
- `signature.txt` — блок-лист сертификатов MalwareBazaar CSCB.

## 3. Установите приложение и заполните базу

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -m pip check
```

Выберите команду инициализации для своей установки. Она создаст базу `decompai` и таблицы, запросит пароль роли и сохранит подключение в `~/.config/decompai/database.json`.

```sh
# macOS с новым сервером Homebrew
.venv/bin/decompai db init --host 127.0.0.1 --port 5432 --user "$(id -un)" --name decompai

# Ubuntu или существующий сервер с ролью postgres
.venv/bin/decompai db init --host 127.0.0.1 --port 5432 --user postgres --name decompai
```

Импортируйте все три источника и проверьте результат.

```sh
.venv/bin/decompai db import --hashes full_sha256.txt --certificates signature.txt --rules rules
.venv/bin/decompai db status
```

В выводе импорта `active_files` показывает число файлов с успешно скомпилированными правилами. В выводе статуса проверьте, что `known_hashes`, `certificate_blocklist` и `yara_sources` больше нуля. В `rule_errors` перечислены ошибки компиляции. После импорта приложение использует данные из PostgreSQL.

## 4. Запустите веб-интерфейс

```sh
.venv/bin/decompai ui
```

Откройте [локальный интерфейс](http://127.0.0.1:8765/). Для проверки загрузите учебный файл `examples/empty.exe`. В отчёте этапы «База MalwareBazaar» и «Загруженные правила» показывают состояние проверок. Для остановки нажмите Ctrl+C. При следующем запуске достаточно запустить PostgreSQL и повторить команду этого шага.
