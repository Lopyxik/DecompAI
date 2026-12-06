# Установка и запуск DecompAI

Команды выполняются из корня проекта. Для быстрого анализа и веб-интерфейса достаточно Python. PostgreSQL нужен для проверки по базам индикаторов, Ghidra — для углублённого анализа.

## Модули проекта

| Пакет внутри `decompai/` | Ответственность |
|---|---|
| `static_analysis/` | Статический анализ PE в изолированном процессе. Заголовки, импорты, строки, YARA, сертификаты и ASM-контекст Capstone. |
| `database/` | Подключение к PostgreSQL, схема, импорт и публикация индикаторов, поиск совпадений и сохранение истории. |
| `dynamic_analysis/` | Место для динамического анализа. Запуск в песочнице пока не реализован. В отчёте сохраняется причина пропуска. |
| `ghidra/` | Запуск Ghidra headless, экспорт сведений о функциях и вызовах для графа. Получение ASM и C-псевдокода выбранной функции по отдельному запросу. |
| `call_graph/` | Отбор функций по статическим признакам, построение узлов и направленных связей для JSON и UI. |
| `correlation/` | Чтение существующих журналов `--trace`. Автоматическое сопоставление действий журнала с функциями пока не реализовано. |
| `feeds/` | Обновление индикаторов из YARA Forge и MalwareBazaar по команде `decompai db update`. Пакет получает правила, SHA-256 и список сертификатов, затем передаёт их модулю БД. |

CLI и веб-интерфейс вызывают общий `pipeline.analyze()`. Порядок этапов задаёт `pipeline.py`, запись `report.json` и `findings.txt` выполняет `reporting.py`.

## Быстрый запуск

**Windows x64, PowerShell** с установленным Python 3.12 x64

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\decompai.exe analyze .\examples\empty.exe --static-only
.\.venv\Scripts\decompai.exe ui
```

**macOS и Linux** с Python 3.12

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/decompai analyze examples/empty.exe --static-only
.venv/bin/decompai ui
```

Окно терминала с командой `ui` должно оставаться открытым. Интерфейс доступен по адресу [127.0.0.1:8765](http://127.0.0.1:8765/).

### Базы индикаторов и Ghidra в Windows

После установки и запуска сервера PostgreSQL создайте базу командой ниже. Введите пароль существующей роли `postgres` по запросу.

```powershell
.\.venv\Scripts\decompai.exe db init --host 127.0.0.1 --port 5432 --user postgres --name decompai
```

Если есть своя коллекция правил, импортируйте её через `db import --rules .\rules`. Для обновлений скопируйте шаблон конфигурации в профиль пользователя и впишите ключ MalwareBazaar.

```powershell
$config = Join-Path $HOME '.config\decompai\feeds.json'
if (!(Test-Path $config)) { Copy-Item .\feeds.example.json $config }
notepad $config
.\.venv\Scripts\decompai.exe db update
.\.venv\Scripts\decompai.exe db status
```

Для `--deep` распакуйте Ghidra и установите требуемый для её версии JDK. Укажите реальные каталоги в текущем PowerShell. Каталог Ghidra должен содержать `support\analyzeHeadless.bat`, а JDK — `bin\javac.exe`.

```powershell
$env:DECOMPAI_GHIDRA_HOME = 'C:\Tools\ghidra_12.2_PUBLIC'
$env:DECOMPAI_JAVA_HOME = 'C:\Tools\jdk-25'
.\.venv\Scripts\decompai.exe analyze .\examples\empty.exe --deep
```

Статус этого прохода указан в `ghidra.status` файла `report.json`. Для проверки подписей Authenticode можно дополнительно поместить `osslsigncode.exe` в `PATH`.

Далее приведены команды настройки PostgreSQL и Ghidra для macOS и Linux.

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

## Обновление баз из интернета

Для существующей установки используйте отдельную команду:

```sh
.venv/bin/decompai db update
.venv/bin/decompai db status
```

Она использует сохранённое подключение `~/.config/decompai/database.json`, автоматически добавляет необходимые поля и таблицу состояния обновлений. Настройки PostgreSQL и уже накопленные SHA-256 сохраняются. Новую установку сначала настройте через `db init`; исторические хеши импортируйте из `full_sha256.txt`.

Скопируйте `feeds.example.json` в `~/.config/decompai/feeds.json`, задайте свой ключ в поле `malwarebazaar_api_key` и ограничьте доступ:

```sh
mkdir -p ~/.config/decompai
# Выполняйте копирование только если конфигурация ещё не создана.
cp -n feeds.example.json ~/.config/decompai/feeds.json
chmod 600 ~/.config/decompai/feeds.json
```

Альтернативы: `--config /путь/к/config.json` или переменная `DECOMPAI_FEEDS_CONFIG`. Ключ из `DECOMPAI_BAZAAR_API_KEY` имеет приоритет над JSON. Ключ передаётся только в заголовке `Auth-Key` запросов к MalwareBazaar. Реальные ключи и пароли не добавляйте в Git; корневые `config.json` и `feeds.json` исключены из репозитория.

Обновляемые источники:

- **YARA:** [YARA Forge latest, пакет full](https://github.com/YARAHQ/yara-forge/releases/latest). Проверяется SHA-256 архива, если GitHub публикует его; распакованные исходники и скомпилированный набор сохраняются в PostgreSQL. При обновлении новый релиз Forge компилируется вместе с локальными правилами из PostgreSQL. Если предыдущая версия уже заменила ваши локальные правила, один раз выполните `.venv/bin/decompai db import --rules rules` из каталога проекта, затем `.venv/bin/decompai db update --only yara`. Неизменившийся архив повторно не компилируется; `--force` принудительно пересобирает его.
- **SHA-256 и сведения об образцах:** [MalwareBazaar recent_detections](https://bazaar.abuse.ch/api/#recent_detections), по умолчанию за 168 часов. Это образцы с определённым семейством за ограниченное окно, а не полная выгрузка. Старые хеши остаются в БД, новые добавляются, сведения обновляются. При перерыве дольше выбранного окна команда предупреждает о пропуске; для исторического покрытия снова импортируйте полную SHA-256 выгрузку. Полная выгрузка хешей не содержит семейства; оно появляется для записей, полученных из API.
- **Сертификаты:** [MalwareBazaar CSCB](https://bazaar.abuse.ch/api/#cscb), `query=get_cscb`. Обновляется полный снимок этого источника, включая удаление снятых с блокировки сертификатов. Пустой или некорректный ответ не заменяет рабочий список.

При анализе точное совпадение SHA-256 связывает файл с известным образцом: в `report.json` появляется `database.known_sample` с семейством (`signature`), тегами и ссылкой на MalwareBazaar, если эти сведения доступны. Семейство отображается в обычном отчёте и интерфейсе. Совпадение сертификата остаётся отдельной эвристикой и не доказывает тождество файлов. Анализ использует только локальную БД; сетевые обращения выполняет команда обновления.

Можно выбрать источники и окно:

```sh
.venv/bin/decompai db update --only hashes certificates --hours 48
.venv/bin/decompai db update --only yara --force
```

Все выбранные источники публикуются одной транзакцией: при сетевой ошибке, некорректных данных или любой ошибке компиляции YARA изменения индикаторов откатываются. Миграция схемы выполняется отдельно. Повторный запуск не создаёт дубликатов, одновременные обновления блокируются, временные файлы удаляются. Успех возвращает код 0 и JSON; ошибка — код 2. `db status` показывает время и результаты последних успешных обновлений в поле `updates`.

Команда выполняет одно обновление и завершается. Для автоматического запуска по расписанию добавьте её в системный планировщик, например в `crontab -e` каждый день в 04:00 по часовому поясу системы (замените путь на свой):

```cron
0 4 * * * /absolute/path/DecompAI/.venv/bin/decompai db update >> /absolute/path/DecompAI/feed-update.log 2>&1
```

PostgreSQL должен работать во время запуска. Если окружение называется `venv`, используйте `venv/bin/decompai` вместо `.venv/bin/decompai`.

## 4. Установите и подключите Ghidra (необязательно)

Кнопка «Углублённый анализ» и параметр CLI `--deep` запускают Ghidra для статического разбора нативных x86/x64 PE. Java-скрипты настройки и экспорта находятся в `decompai/ghidra/scripts/`. Этот проход собирает сведения о функциях и связях для графа вызовов, без автоматической выгрузки ASM и C-псевдокода. Код нужной функции запрашивается отдельно по кнопке «Декомпилировать по RVA» на вкладке «Код Ghidra».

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

Граф сохраняет все статически восстановленные связи, включая вызовы обычных функций. Подозрительные сочетания API выделяются цветом, но не удаляют остальной контекст. Сочетание открытия файла, записи и запуска процесса выделяется для просмотра и само по себе даёт 0 баллов.

В интерфейсе доступны три вида:

- **Цепочки вызовов** — окружение выбранной функции на 1–6 переходов по входящим и исходящим связям. Общий внешний API не связывает независимые функции в цепочку.
- **Прямые связи** — вызывающие и вызываемые функции с постраничным просмотром.
- **Весь граф** — все компоненты восстановленного графа.

Поиск принимает имя функции или RVA. Внешние API можно скрыть. Нажатие на узел открывает сведения, причины выделения, ссылки на находки и доступный код; переход «Показать связи функции» работает и для обычных функций. В обзоре цепочек нажатие на ребро показывает направление и все RVA инструкций вызова. Циклы и рекурсия сохраняются. Граф можно перемещать мышью, масштабировать и вписывать в область просмотра. Кнопки узлов и рёбер поддерживают Enter и пробел.

Обзор отображает до 120 узлов и 400 рёбер, явно сообщает об ограничении и оставляет полный граф в JSON. Для большого графа выберите функцию через поиск и уменьшите глубину. Колонки показывают расстояние от выбранного узла, а не порядок исполнения. В режиме всего графа независимые компоненты имеют собственные начальные узлы.

CLI сохраняет граф в `ghidra.call_graph` файла `report.json` при запуске с `--deep`. Повторные вызовы объединяются в ребро с массивом `sites`. Неразрешённые вызовы не превращаются в вымышленные связи; их число и ограничения обхода доступны на уровне отчёта и, в новых отчётах, каждой функции. Частичный разбор отражает только доступный код. Для восстановления связей, удалённых старым сборщиком, повторите углублённый анализ.

### Код выбранной функции

После углублённого анализа выберите внутренний узел графа и нажмите **«Декомпилировать по RVA»** в его карточке. Та же кнопка доступна в списке функций ниже графа. Код получается только для выбранной функции; для внешних API запрос не предлагается. Результат появляется в раскрываемых блоках **ASM** и **C-псевдокод** в карточке. Можно переключаться между узлами, пока идёт запрос.

Браузер повторно передаёт выбранный файл локальному серверу, который проверяет его SHA-256 по исходному отчёту. Ghidra заново импортирует файл во временный проект и получает код функции с точным начальным RVA. Общий лимит — 120 секунд, декомпиляция одной функции — до 15 секунд; вывод ограничен 4096 инструкциями ASM и 64000 символами C. Ограничения, ошибки и доступные частичные результаты показываются в карточке; после сбоя можно повторить запрос. Загруженная программа не запускается.

Дополнительный результат сохраняется в `ghidra.function_details["<RVA в десятичной записи>"]` файлов `report.json` и `findings.txt` текущего запуска. Успешный результат повторно используется без запуска Ghidra. Исходный граф, находки, рейтинг и вердикт сохраняются; первоначальная запись анализа в PostgreSQL остаётся снимком исходного прохода. Временный файл и проект Ghidra удаляются после запроса.

YARA-находки получают русские пояснения в JSON, TXT и интерфейсе. Каталог `decompai/static_analysis/yara_descriptions.py` содержит пояснения распространённых правил PE и возможностей Windows; сигнатуры компиляторов, упаковщиков и криптографии получают пояснение своей категории. Для неизвестных правил явно указано, что специального перевода нет. Оригинал автора сохраняется в `metadata.description`, показывается отдельно в интерфейсе и TXT. Поле `description_ru` стороннего правила имеет приоритет. Эти пояснения не меняют баллы, тип находки и доказательства.

Проверки изменений графа и YARA:

```bash
DECOMPAI_DB_CONFIG='' .venv/bin/python -m unittest discover -s tests -q
node --test tests/test_call_graph.js
DECOMPAI_TEST_GHIDRA=1 .venv/bin/python -m unittest discover -s tests -p test_heuristics.py -v
```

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
