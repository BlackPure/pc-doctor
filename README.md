# PC Doctor (`pc-doctor`)

Локальный плагин Antigravity для глубокого двухфазного аудита, детерминированного бенчмаркинга и безопасной оптимизации Windows ПК.

## Команды

| Команда | Режим | Что делает |
|---|---|---|
| `/pc-tune` | **Полный 2-фазный аудит** | Параллельно запускает 4 read-only субагента (Ядро/Службы, Железо/Драйверы/SMART, Производительность/Бенчмарк, Графика/UI/Скриншот), коррелирует корневые причины, делит план на Tier-1 и Tier-2 и **останавливается** до явного подтверждения оператора. |
| `/pc-tune quick` | **Быстрый срез** | Паспорт ПК, проверка инвариантов (`pc_invariants_check`) и короткий срез производительности + бенчмарк без изменений в ОС. |
| `/pc-tune apply <IDs>` | **Фаза 2 (применение)** | Выполняет только утверждённые оператором пункты: создаёт `.reg`-бэкапы и точку восстановления (`pc_backup_snapshot`), проверяет AST PowerShell 5.1 и защищённые инварианты, применяет пошагово с автооткатом при любом сбое. |
| `/pc-tune rollback <backup_id>` | **Откат** | Откатывает конкретный шаг или весь снимок (`rollback.ps1` + `.reg`-импорт + `revert_ps` в обратном порядке). |
| `/pc-tune bench` | **Бенчмарк до/после** | Запускает детерминированный замер CPU SHA-256, Timer Jitter (`p50/p95/max`), SSD 4K I/O и сравнивает с базовым снимком. |

## Архитектура безопасности (Tier-1 / Tier-2 + Hard Gates)

1. **Строгий двухфазный режим:** в Фазе 1 в ОС вносится ровно `0` изменений.
2. **Физический замок `pc_apply_plan`:** инструмент отклоняет выполнение без одновременного наличия:
   - `confirmed: true` (после явного одобрения оператора);
   - валидного `backup_id` из `pc_backup_snapshot` (с существующим `manifest.json`);
   - прохождения статической проверки безопасности (`config/invariants.json`) и AST-парсера Windows PowerShell 5.1 на всех `apply_ps` и `revert_ps`.
3. **Неприкасаемые инварианты (`config/invariants.json`):** защищённые службы (`WSLService`, `MuMuPlayer*`, `AmneziaVPN*`, `zapret`, `NVDisplay*`, `NvContainer*`, `Spooler`, `Wcmsvc`, `RasMan`, `mpssvc`, `Audiosrv`), файл подкачки, C-states (`IDLEDISABLE=0`), Hyper-V/VBS, Windows Defender, UAC, BIOS и запрет автоматической перезагрузки ПК.
4. **Автооткат:** после каждого шага запускается `pc_invariants_check`; при ошибке выполнения или нарушении инварианта шаг немедленно откатывается через свой `revert_ps`, а оставшиеся шаги останавливаются.

## Хранилище бэкапов и бенчмарков

- Бэкапы и автономные скрипты отката: `C:\PC_Audit_Backups\pc-doctor\<backup_id>\` (`manifest.json`, `*.reg`, `rollback.ps1`).
- Бенчмарки до/после: `C:\PC_Audit_Backups\pc-doctor\benchmarks\<label>.json`.
- Ручной откат из PowerShell 5.1 (если нужно откатиться вне агента):
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File "C:\PC_Audit_Backups\pc-doctor\<backup_id>\rollback.ps1"
  ```

## MCP-сервер `pc-doctor-mcp` (9 инструментов)

- Read-only: `pc_inventory`, `pc_events_services`, `pc_hardware_smart`, `pc_perf_bench`, `pc_visual_audit`, `pc_invariants_check`.
- Управляемые (Фаза 2): `pc_backup_snapshot`, `pc_apply_plan`, `pc_rollback`.

## Перенос на другой ПК / ноутбук (Windows 10/11, AMD/Intel, RTX, NVMe, OLED)

Плагин полностью портативен (использует только стандартную библиотеку Python 3.10+ через команду `python` в `mcp_config.json` без pip-зависимостей):
1. Скопируй каталог `%USERPROFILE%\.gemini\config\plugins\pc-doctor\` в `%USERPROFILE%\.gemini\config\plugins\pc-doctor\` на новом ПК.
2. Убедись, что `python --version` доступен в PATH (`Python 3.10+`).
3. Запусти самопроверку:
   ```powershell
   python "$env:USERPROFILE\.gemini\config\plugins\pc-doctor\scripts\selftest.py"
   ```
4. Поддерживаются ноутбуки с гибридной графикой (iGPU + RTX Optimus/MUX), DDR5, нативный NVMe SMART, Modern Standby (S0ix), AC/DC профили, Windows 11 HDR/ACM/VRR, OLED-индикаторы и защита OEM-служб (Lenovo Vantage/Legion Toolkit, AMD External Events, NVIDIA).

## Проверка и тесты

```powershell
python -m unittest discover -s "$env:USERPROFILE\.gemini\config\plugins\pc-doctor\tests" -v
python "$env:USERPROFILE\.gemini\config\plugins\pc-doctor\scripts\selftest.py"
```
