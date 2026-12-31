# PC Doctor (`pc-doctor` v2.0.0)

Универсальный плагин Antigravity для глубокой двухфазной диагностики, анти-миф аудита, подбора официальных WHQL-драйверов, нагрузочного стресс-профилирования и безопасной оптимизации **любого Windows 10/11 ПК или ноутбука** (Intel/AMD, NVIDIA/AMD/Intel GPU, SATA/NVMe, LCD/OLED).

## Что нового в v2.0.0

- **Универсальная база из 10 реальных источников (`config/tweak_catalog.json`, 54+ записей):** синтез проверенных настроек и очистка от плацебо из `AtlasOS`, `ReviOS`, `Chris Titus Tech WinUtil`, `Win11Debloat`, `RyTuneX`, `ET-Optimizer`, `Hellzerg Windows Optimizer`, `BoosterX`, `PC_Opt_Evolution` и технических гайдов (`Jinshi`, `Tech YES City`, `Xilly`).
- **Анти-миф детектор (`MYTH-01..MYTH-10`):** активно находит на ПК вредные или ложные твики из сторонних «FPS-паков» (`bcdedit useplatformclock=Yes`, `disabledynamictick=Yes`, `tscsyncpolicy=Enhanced`, отключённые CPU C-States `IDLEDISABLE=1`, отключённый TCP Auto-Tuning, `CrashDumpEnabled=0`, `SystemResponsiveness=0`, слепо отключённый `OverlayTestMode=5` при высоком DWM, отключённая `MemoryCompression`, подменённый `Segoe UI`) и предлагает их безопасное лечение.
- **Автоадаптация под любое железо (`/pc-tune setup`):** автоматически различает `Desktop` vs `Laptop` (не ломает S0ix, батарею, C-states и OEM-утилиты ноутбуков), `Windows 10` vs `Windows 11`, объём RAM (`>=16 GB`), число ядер и вендора GPU (`NVIDIA`/`AMD`/`Intel`).
- **Универсальный WHQL Driver Advisor (`pc_driver_advisor` / `/pc-tune drivers`):** находит устройства с `ErrCode 28` и устаревшие (>3 лет) драйверы, ищет официальные WHQL `.cab` в Microsoft Update Catalog по `HardwareID`, проверяет доменный белый список и формирует шаблон установки с обязательной проверкой `Get-AuthenticodeSignature -> Valid`.
- **Контролируемый нагрузочный стресс-профилировщик (`pc_stress_profile` / `/pc-tune stress`):** короткий (4–30 с) безопасный read-only тест многопоточной нагрузки CPU + 64 МБ последовательный и 4K `fsync` тест SSD + живой мониторинг `% Processor Performance`, `% DPC Time`, `% Interrupt Time` и реальных линий/поколения PCIe и температур GPU под нагрузкой.

## Команды `/pc-tune`

| Команда | Назначение | Изменения ОС |
| :--- | :--- | :--- |
| `/pc-tune` | Полный 6-доменный аудит + 4 параллельных субагента + каталог твиков + WHQL-советник | **0 (Read-Only)** |
| `/pc-tune setup` | Универсальный режим «Любой ПК под ключ» (включая стресс-профиль и готовый план) | **0 (Read-Only)** |
| `/pc-tune tweaks [category]` | Сверка с 10-источниковым каталогом твиков и детектором вредных мифов | **0 (Read-Only)** |
| `/pc-tune stress [sec]` | Контролируемый нагрузочный тест CPU / SSD 4K fsync / DPC / GPU PCIe | **0 (Read-Only)** |
| `/pc-tune drivers` | Поиск отсутствующих/устаревших драйверов и официальных WHQL-пакетов | **0 (Read-Only)** |
| `/pc-tune quick` | Быстрый срез (паспорт, инварианты, твик-скор, микро-бенчмарк) | **0 (Read-Only)** |
| `/pc-tune bench [label] [compare]` | Детерминированный микро-бенчмарк CPU / Timer Jitter / SSD 4K (до/после) | **0 (Read-Only)** |
| `/pc-tune apply <IDs>` | Фаза 2: бэкап + AST/safety гейт + пошаговое применение + автооткат при сбое | **Только подтверждённые ID** |
| `/pc-tune rollback <backup_id>` | Откат отдельного шага или всего снимка (LIFO + `.reg`) | **Восстановление** |

## 12 MCP-инструментов (`pc-doctor-mcp` v2.0.0)

**Read-Only (9):**
1. `pc_inventory` — паспорт ОС, CPU, DDR4/DDR5, материнская плата/BIOS, iGPU+dGPU, батарея/износ, диски, схема питания.
2. `pc_events_services` — Event Logs (14 дней), BSOD/Kernel-Power 41, дампы, `Auto/Stopped` службы, SCM, `DISM /CheckHealth`, WMI, WinRE, задачи планировщика.
3. `pc_hardware_smart` — PnP-ошибки, сырой 12-байтовый ATA SMART + нативный NVMe `StorageReliabilityCounter`, TRIM, NIC/Audio/USB, `nvidia-smi` PCIe/ReBAR.
4. `pc_perf_bench` — скрытые параметры `powercfg /qh` (`AC`/`DC`, `S0ix`/`S3`), VBS, pagefile, счётчики DPC/Interrupt/Disk, автозагрузка и детерминированный микро-бенчмарк до/после.
5. `pc_visual_audit` — мониторы (`EnumDisplaySettings` тек. vs макс. Гц), DPI, ClearType/Avalon, `Segoe UI`, VisualFX, HAGS/MPO, HDR/ICC, OLED Dark Mode, живой замер `dwm.exe`.
6. `pc_invariants_check` — проверка живых инвариантов ОС + статический фильтр безопасности + парсер AST Windows PowerShell 5.1.
7. `pc_tweak_audit` — сверка ПК с `config/tweak_catalog.json` (10 источников, Tier-1/Tier-2, анти-миф детектор).
8. `pc_driver_advisor` — сканирование проблемных/устаревших PnP-устройств и подбор официальных WHQL `.cab` в Microsoft Update Catalog.
9. `pc_stress_profile` — контролируемый 4–30 с нагрузочный профиль CPU / SSD flush / DPC / GPU PCIe.

**Контролируемая Фаза 2 (3):**
10. `pc_backup_snapshot` — экспорт веток реестра в `.reg`, попытка `Checkpoint-Computer`, `manifest.json` и автономный `rollback.ps1`.
11. `pc_apply_plan` — физическая блокировка без `confirmed=true` и валидного `backup_id`, проверка AST + инвариантов перед/после каждого шага и мгновенный автооткат при сбое.
12. `pc_rollback` — откат одного шага или полного снимка.

## Установка на любой Windows ПК

1. Установите Python 3.10+ (в PATH как `python`) и Antigravity.
2. Скопируйте репозиторий в `%USERPROFILE%\.gemini\config\plugins\pc-doctor\`:
   ```powershell
   git clone https://github.com/BlackPure/pc-doctor.git "$env:USERPROFILE\.gemini\config\plugins\pc-doctor"
   ```
3. Проверьте целостность (0 изменений ОС):
   ```powershell
   python "$env:USERPROFILE\.gemini\config\plugins\pc-doctor\scripts\selftest.py"
   ```
4. Перезапустите Antigravity (или обновите плагины) и введите `/pc-tune` или `/pc-tune setup`.
