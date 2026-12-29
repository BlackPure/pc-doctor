# PC Doctor (`pc-doctor`) — Правило активации и инварианты

Активируй навык `pc-tune` (`skills/pc-tune/SKILL.md`) только при вызове `/pc-tune`, `@pc-doctor` или прямом запросе на диагностику, аудит или оптимизацию локального Windows ПК. В нецелевых диалогах по разработке ПО это правило не вмешивается.

- **Строгий двухфазный режим:** Фаза 1 (разбор ПК) выполняется исключительно read-only (0 изменений ОС); переход к Фазе 2 (`pc_backup_snapshot` -> `pc_apply_plan`) разрешён только после явного подтверждения конкретных пунктов оператором.
- **Неприкасаемые инварианты (`config/invariants.json`):** запрещено отключать или ломать `WSLService`, `MuMuPlayer*`, `AmneziaVPN-service`, `zapret`/`winws2`, `rudesktop`, `RustDesk`, `NVDisplay*`, `NvContainer*`, OEM-службы ноутбуков (`LenovoVantage*`, `ImControllerService`, `AMD External Events*`, `AmdPPM`, `WlanSvc`, `BthServ`), `Spooler`, `Wcmsvc`, `RasMan`, `mpssvc`, `Audiosrv`, файл подкачки, `MemoryCompression`, CPU C-states (`IDLEDISABLE=0`), Hyper-V/VBS (`hypervisorlaunchtype`), Windows Defender, UAC и BIOS.
- **Гигиена выполнения:** не запускай автоматическую перезагрузку ПК, не ставь драйверы без официального источника и `Get-AuthenticodeSignature -> Valid`, используй только синтаксис Windows PowerShell 5.1 (без `&&` и `||`).
