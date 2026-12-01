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

## 4. Установите и подключите Ghidra (необязательно)

Ghidra нужна для кнопки «Углублённый анализ» и параметра CLI `--deep`: она восстанавливает функции, вызовы и псевдокод нативных x86/x64 PE без запуска проверяемого EXE. Быстрый анализ работает без неё. Java-файлы в `decompai/ghidra_scripts/` — скрипты настройки и экспорта для Ghidra; отдельно компилировать их не нужно.

### Установите JDK и распакуйте Ghidra

Для Ghidra 12.2 нужен **64-битный JDK 25**. При выборе другой версии сверяйтесь с её `GettingStarted.md` и полем `application.java.min` в `Ghidra/application.properties`. См. [официальную инструкцию Ghidra](https://github.com/NationalSecurityAgency/ghidra#install).

**macOS с Homebrew**

```sh
brew install openjdk@25
export DECOMPAI_JAVA_HOME="$(brew --prefix openjdk@25)/libexec/openjdk.jdk/Contents/Home"
```

**Ubuntu 24.04 / WSL**

Скачайте архив **JDK 25 для Linux** с [Eclipse Temurin](https://adoptium.net/temurin/releases/?version=25), выбрав архитектуру своего Linux: x64 или aarch64. В WSL нужен Linux JDK. Распакуйте архив в отдельный каталог; замените путь к архиву ниже на фактический.

```sh
sudo apt update
sudo apt install unzip
mkdir -p "$HOME/.local/share/decompai/tools/jdk-25"
tar -xzf /путь/к/OpenJDK25U-jdk.tar.gz \
  -C "$HOME/.local/share/decompai/tools/jdk-25" --strip-components=1
export DECOMPAI_JAVA_HOME="$HOME/.local/share/decompai/tools/jdk-25"
```

**На обеих системах** скачайте готовый ZIP из Assets на [странице релизов Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases): `ghidra_<version>_PUBLIC_<date>.zip`, а не архив Source code. Распакуйте его и укажите корень полученного каталога. Пути ниже — примеры для версии 12.2; замените имя архива и каталога на свои.

```sh
mkdir -p "$HOME/.local/share/decompai/tools"
unzip /путь/к/ghidra_12.2_PUBLIC_20261016.zip -d "$HOME/.local/share/decompai/tools"
export DECOMPAI_GHIDRA_HOME="$HOME/.local/share/decompai/tools/ghidra_12.2_PUBLIC"

test -f "$DECOMPAI_GHIDRA_HOME/support/analyzeHeadless"
"$DECOMPAI_JAVA_HOME/bin/java" -version
"$DECOMPAI_JAVA_HOME/bin/javac" -version
```

### Сохраните настройки

Команды `export` действуют в текущем терминале и запущенных из него процессах. Для следующих запусков добавьте обе переменные в `~/.zshrc` (zsh) или `~/.bashrc` (bash), либо создайте файл `~/.config/decompai/ghidra.json`:

```json
{
  "home": "/абсолютный/путь/к/ghidra_12.2_PUBLIC",
  "java_home": "/абсолютный/путь/к/jdk-25"
}
```

Замените значения реальными путями. `home` должен содержать `support/analyzeHeadless`, а `java_home` — `bin/java` и `bin/javac`. В JSON используйте абсолютные пути: переменные вида `$HOME` не подставляются.

Приоритет пути Ghidra: `DECOMPAI_GHIDRA_HOME` → `GHIDRA_HOME` → `home` в JSON. Приоритет JDK: `DECOMPAI_JAVA_HOME` → `java_home` в JSON → `JAVA_HOME`; без них Java выбирается средствами запуска Ghidra. После изменения настроек перезапустите `decompai ui` и обновите страницу.

### Проверьте подключение и выполните анализ

```sh
.venv/bin/python -c 'from decompai.ghidra import availability; print(availability())'
.venv/bin/decompai analyze examples/empty.exe --deep --out out/ghidra-check
```

Первая команда должна вывести `available: True` и версию. Она проверяет наличие установки, но не запускает JVM. Вторая проверяет весь путь, включая Java и скрипты DecompAI. Откройте выведенный `report.json`: состояние находится в `ghidra.status`, объяснение — в `ghidra.reason`, при ошибке последние строки журнала — в `ghidra.log_tail`. Код завершения CLI сам по себе не подтверждает успех Ghidra: базовый анализ может завершиться успешно и при ошибке углублённого этапа.

В веб-интерфейсе сначала загрузите нативный x86/x64 PE, затем нажмите «Углублённый анализ». Результат появится на вкладке «Код Ghidra».

Если подключение не работает:

- `unavailable` / «Ghidra не настроена»: проверьте путь к корню распакованного релиза и настройки в терминале, из которого запущен сервер.
- `failed`, ошибка Java или компиляции скрипта: проверьте версии `java` и `javac` выбранного JDK и `ghidra.log_tail`; `available: True` ещё не гарантирует совместимость JDK.
- Кнопка неактивна: дождитесь окончания быстрой проверки и убедитесь, что выбран поддерживаемый нативный x86/x64 PE и Ghidra обнаружена.
- `timeout`, `limit` или `partial`: достигнут лимит либо получены неполные данные. DecompAI ограничивает весь процесс 120 секундами и суммарной памятью 2 ГиБ, JVM heap — 1 ГиБ, автоанализ файла — 50 секундами. Доступные частичные результаты сохраняются; детали приведены в `ghidra.reason` и `ghidra.limits`.

## 5. Запустите веб-интерфейс

```sh
.venv/bin/decompai ui
```

Откройте [локальный интерфейс](http://127.0.0.1:8765/). Для проверки загрузите учебный файл `examples/empty.exe`. В отчёте этапы «База MalwareBazaar» и «Загруженные правила» показывают состояние проверок. Для остановки нажмите Ctrl+C. При следующем запуске достаточно запустить PostgreSQL и повторить команду этого шага.
