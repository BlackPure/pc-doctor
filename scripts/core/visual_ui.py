"""Step 6: Visual, Display, OLED/HDR/ACM/VRR, Per-Monitor DPI, Font/ClearType, DWM, HAGS, and MPO audit."""

from __future__ import annotations

from typing import Any

from .ps_runner import run_ps_json


def _build_visual_ui_ps(dwm_sample_sec: int) -> str:
    return rf"""
$dwmSec = {int(dwm_sample_sec)}
$blockers = @()

$monIds = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID -ErrorAction SilentlyContinue)
$monParams = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorBasicDisplayParams -ErrorAction SilentlyContinue)
$monConn = @(Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorConnectionParams -ErrorAction SilentlyContinue)

$monitors = @($monIds | ForEach-Object {{
    $name = -join ($_.UserFriendlyName | Where-Object {{ $_ -ne 0 }} | ForEach-Object {{ [char]$_ }})
    $mfr = -join ($_.ManufacturerName | Where-Object {{ $_ -ne 0 }} | ForEach-Object {{ [char]$_ }})
    $inst = $_.InstanceName
    $p = $monParams | Where-Object {{ $_.InstanceName -eq $inst }} | Select-Object -First 1
    $c = $monConn | Where-Object {{ $_.InstanceName -eq $inst }} | Select-Object -First 1
    @{{
        manufacturer = $mfr
        name = $name
        instance = $inst
        active = $_.Active
        size_cm = if ($p) {{ "$($p.MaxHorizontalImageSize)x$($p.MaxVerticalImageSize)" }} else {{ $null }}
        video_output_tech = if ($c) {{ $c.VideoOutputTechnology }} else {{ $null }}
    }}
}})

Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
$dispCode = @"
using System;
using System.Runtime.InteropServices;
public class PcDocDispInfo {{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct DEVMODE {{
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
        public short dmSpecVersion; public short dmDriverVersion; public short dmSize; public short dmDriverExtra;
        public int dmFields; public int dmPositionX; public int dmPositionY; public int dmDisplayOrientation; public int dmDisplayFixedOutput;
        public short dmColor; public short dmDuplex; public short dmYResolution; public short dmTTOption; public short dmCollate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
        public short dmLogPixels; public int dmBitsPerPel; public int dmPelsWidth; public int dmPelsHeight;
        public int dmDisplayFlags; public int dmDisplayFrequency;
        public int dmICMMethod; public int dmICMIntent; public int dmMediaType; public int dmDitherType;
        public int dmReserved1; public int dmReserved2; public int dmPanningWidth; public int dmPanningHeight;
    }}
    [DllImport("user32.dll", CharSet = CharSet.Ansi)]
    public static extern bool EnumDisplaySettings(string lpszDeviceName, int iModeNum, ref DEVMODE lpDevMode);
    [DllImport("user32.dll")]
    public static extern uint GetDpiForSystem();
    public static int[] GetModeStats(string dev) {{
        DEVMODE cur = new DEVMODE(); cur.dmSize = (short)Marshal.SizeOf(typeof(DEVMODE));
        EnumDisplaySettings(dev, -1, ref cur);
        int maxW = 0, maxH = 0, maxHzAtCur = 0, maxHzAtMax = 0;
        DEVMODE dm = new DEVMODE(); dm.dmSize = (short)Marshal.SizeOf(typeof(DEVMODE));
        int i = 0;
        while (EnumDisplaySettings(dev, i++, ref dm)) {{
            if (dm.dmPelsWidth * dm.dmPelsHeight > maxW * maxH) {{
                maxW = dm.dmPelsWidth; maxH = dm.dmPelsHeight; maxHzAtMax = dm.dmDisplayFrequency;
            }} else if (dm.dmPelsWidth == maxW && dm.dmPelsHeight == maxH && dm.dmDisplayFrequency > maxHzAtMax) {{
                maxHzAtMax = dm.dmDisplayFrequency;
            }}
            if (dm.dmPelsWidth == cur.dmPelsWidth && dm.dmPelsHeight == cur.dmPelsHeight && dm.dmDisplayFrequency > maxHzAtCur) {{
                maxHzAtCur = dm.dmDisplayFrequency;
            }}
        }}
        return new int[] {{ cur.dmPelsWidth, cur.dmPelsHeight, cur.dmDisplayFrequency, cur.dmBitsPerPel, maxHzAtCur, maxW, maxH, maxHzAtMax }};
    }}
}}
"@
Add-Type -TypeDefinition $dispCode -ErrorAction SilentlyContinue

$screens = @()
$sysDpi = $null
try {{ $sysDpi = [PcDocDispInfo]::GetDpiForSystem() }} catch {{}}
foreach ($scr in [System.Windows.Forms.Screen]::AllScreens) {{
    $st = $null
    try {{ $st = [PcDocDispInfo]::GetModeStats($scr.DeviceName) }} catch {{}}
    $screens += @{{
        device = $scr.DeviceName
        primary = $scr.Primary
        bounds = "$($scr.Bounds.Width)x$($scr.Bounds.Height)"
        work_area = "$($scr.WorkingArea.Width)x$($scr.WorkingArea.Height)"
        current_mode = if ($st) {{ "$($st[0])x$($st[1])@$($st[2])Hz" }} else {{ $null }}
        bpp = if ($st) {{ $st[3] }} else {{ $scr.BitsPerPixel }}
        max_hz_at_current_res = if ($st) {{ $st[4] }} else {{ $null }}
        max_native_mode = if ($st) {{ "$($st[5])x$($st[6])@$($st[7])Hz" }} else {{ $null }}
        below_max_hz = if ($st -and $st[4] -gt $st[2]) {{ $true }} else {{ $false }}
    }}
}}

$gd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' -ErrorAction SilentlyContinue
$dwmReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' -ErrorAction SilentlyContinue
$dxGlobal = (Get-ItemProperty 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences' -ErrorAction SilentlyContinue).DirectXUserGlobalSettings
$desk = Get-ItemProperty 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue
$vfx = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects' -ErrorAction SilentlyContinue
$adv = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -ErrorAction SilentlyContinue
$pers = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -ErrorAction SilentlyContinue

# Per-monitor DPI (crucial for HiDPI / 2560x1600 15.3" OLED laptops)
$perMonDpi = @{{}}
if (Test-Path 'HKCU:\Control Panel\Desktop\PerMonitorSettings') {{
    Get-ChildItem 'HKCU:\Control Panel\Desktop\PerMonitorSettings' -ErrorAction SilentlyContinue | ForEach-Object {{
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $perMonDpi[$_.PSChildName] = $p.DpiValue
    }}
}}

# OLED panel care signals (dark theme, taskbar auto-hide, screen sleep timeout)
$sr3 = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3' -Name Settings -ErrorAction SilentlyContinue).Settings
$tbAutoHide = if ($sr3 -is [byte[]] -and $sr3.Length -ge 9) {{ ($sr3[8] -band 1) -eq 1 }} else {{ $null }}
$vidLines = @(powercfg /qh SCHEME_CURRENT SUB_VIDEO VIDEOIDLE 2>&1)
$vidAc = $null; $vidDc = $null
foreach ($l in $vidLines) {{
    if ($l -match '0x[0-9a-fA-F]{{8}}') {{
        if ($l -match 'AC|от сети') {{ $vidAc = [Convert]::ToInt32($matches[0], 16) }}
        elseif ($l -match 'DC|от батарей') {{ $vidDc = [Convert]::ToInt32($matches[0], 16) }}
    }}
}}

$avalon = @{{}}
if (Test-Path 'HKCU:\SOFTWARE\Microsoft\Avalon.Graphics') {{
    Get-ChildItem 'HKCU:\SOFTWARE\Microsoft\Avalon.Graphics' -ErrorAction SilentlyContinue | ForEach-Object {{
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $avalon[$_.PSChildName] = @{{
            clear_type_level = $p.ClearTypeLevel
            pixel_structure = $p.PixelStructure
            gamma_level = $p.GammaLevel
            enhanced_contrast = $p.EnhancedContrastLevel
        }}
    }}
}}

$fs = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\FontSubstitutes' -ErrorAction SilentlyContinue
$fontsReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts' -ErrorAction SilentlyContinue
$segoeSubst = @{{
    segoe_ui = $fs.'Segoe UI'
    ms_shell_dlg = $fs.'MS Shell Dlg'
    ms_shell_dlg_2 = $fs.'MS Shell Dlg 2'
}}
$segoeReg = @{{
    regular = $fontsReg.'Segoe UI (TrueType)'
    bold = $fontsReg.'Segoe UI Bold (TrueType)'
    semibold = $fontsReg.'Segoe UI Semibold (TrueType)'
    light = $fontsReg.'Segoe UI Light (TrueType)'
    black = $fontsReg.'Segoe UI Black (TrueType)'
}}
$segoeFilesOk = (Test-Path 'C:\Windows\Fonts\segoeui.ttf') -and (Test-Path 'C:\Windows\Fonts\segoeuib.ttf')

$hdrStore = @()
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\MonitorDataStore') {{
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\MonitorDataStore' -ErrorAction SilentlyContinue | ForEach-Object {{
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        $hdrStore += @{{
            monitor = $_.PSChildName
            hdr_enabled = $p.HDREnabled
            advanced_color = $p.AdvancedColorEnabled
            auto_color_mgmt = $p.AutoColorManagementEnabled
            sdr_brightness = $p.SDRContentBrightness
        }}
    }}
}}
$iccProfiles = @()
if (Test-Path 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\ICM\ProfileAssociations\Display') {{
    Get-ChildItem 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\ICM\ProfileAssociations\Display' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {{
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p.ICMProfile -or $p.ICMProfileAC) {{
            $iccProfiles += @{{ display = $_.PSChildName; profile = $p.ICMProfile; profile_ac = $p.ICMProfileAC }}
        }}
    }}
}}

$shellProcs = @()
foreach ($sp in @('dwm','explorer','ShellExperienceHost','StartMenuExperienceHost','SearchHost','TextInputHost')) {{
    Get-Process -Name $sp -ErrorAction SilentlyContinue | ForEach-Object {{
        $shellProcs += @{{
            name = $_.ProcessName
            pid = $_.Id
            ws_mb = [math]::Round($_.WorkingSet64 / 1MB, 1)
            pm_mb = [math]::Round($_.PrivateMemorySize64 / 1MB, 1)
            handles = $_.HandleCount
            cpu_s = if ($_.CPU) {{ [math]::Round($_.CPU, 1) }} else {{ 0 }}
        }}
    }}
}}

$dwmSample = $null
try {{
    $c = @(Get-Counter -Counter @('\Process(dwm)\% Processor Time','\GPU Engine(*engtype_3D)\Utilization Percentage') -SampleInterval 1 -MaxSamples $dwmSec -ErrorAction Stop)
    $dwmVals = @()
    $gpuVals = @()
    foreach ($s in $c) {{
        $d = ($s.CounterSamples | Where-Object {{ $_.Path -like '*\process(dwm)*' }} | Select-Object -First 1)
        if ($d) {{ $dwmVals += [double]$d.CookedValue }}
        $g = ($s.CounterSamples | Where-Object {{ $_.Path -like '*engtype_3d*' }} | Measure-Object CookedValue -Sum).Sum
        $gpuVals += [double]$g
    }}
    $dwmSample = @{{
        samples = $dwmSec
        dwm_cpu_min_pct = if ($dwmVals.Count -gt 0) {{ [math]::Round(($dwmVals | Measure-Object -Minimum).Minimum, 2) }} else {{ $null }}
        dwm_cpu_avg_pct = if ($dwmVals.Count -gt 0) {{ [math]::Round(($dwmVals | Measure-Object -Average).Average, 2) }} else {{ $null }}
        dwm_cpu_max_pct = if ($dwmVals.Count -gt 0) {{ [math]::Round(($dwmVals | Measure-Object -Maximum).Maximum, 2) }} else {{ $null }}
        gpu_3d_avg_pct = if ($gpuVals.Count -gt 0) {{ [math]::Round(($gpuVals | Measure-Object -Average).Average, 2) }} else {{ $null }}
    }}
}} catch {{
    $blockers += "DWM/GPU counter sample error: $($_.Exception.Message)"
}}

@{{
    ok = $true
    monitors = $monitors
    screens = $screens
    dpi = @{{ system_dpi = $sysDpi; log_pixels = $desk.LogPixels; win8_dpi_scaling = $desk.Win8DpiScaling; per_monitor = $perMonDpi }}
    graphics_stack = @{{
        hags_hw_sch_mode = $gd.HwSchMode
        mpo_overlay_test_mode = $dwmReg.OverlayTestMode
        dx_user_global_settings = $dxGlobal
        hdr_monitor_store = $hdrStore
        icc_profiles = $iccProfiles
    }}
    oled_care = @{{
        apps_dark_mode = ($pers.AppsUseLightTheme -eq 0)
        system_dark_mode = ($pers.SystemUsesLightTheme -eq 0)
        taskbar_autohide = $tbAutoHide
        display_idle_ac_sec = $vidAc
        display_idle_dc_sec = $vidDc
    }}
    fonts_cleartype = @{{
        font_smoothing = $desk.FontSmoothing
        font_smoothing_type = $desk.FontSmoothingType
        avalon = $avalon
        substitutes = $segoeSubst
        segoe_ui_registry = $segoeReg
        segoe_ui_files_present = $segoeFilesOk
    }}
    visual_effects = @{{
        visual_fx_setting = $vfx.VisualFXSetting
        drag_full_windows = $desk.DragFullWindows
        listview_shadow = $adv.ListviewShadow
        listview_alpha_select = $adv.ListviewAlphaSelect
        taskbar_animations = $adv.TaskbarAnimations
        enable_transparency = $pers.EnableTransparency
    }}
    shell_processes = $shellProcs
    dwm_live_sample = $dwmSample
    infra_blockers = $blockers
}} | ConvertTo-Json -Depth 6 -Compress
"""


def collect_visual_audit(dwm_sample_sec: int = 15, timeout: int = 60) -> dict[str, Any]:
    """Audit displays, OLED/HDR/ACM/VRR, DPI, ClearType, Segoe UI, VisualFX, HAGS/MPO, and DWM."""
    dwm_sample_sec = max(1, min(int(dwm_sample_sec), 30))
    return run_ps_json(_build_visual_ui_ps(dwm_sample_sec), timeout=timeout)
