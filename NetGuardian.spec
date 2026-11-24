# -*- mode: python ; coding: utf-8 -*-
import sys
import os

block_cipher = None

added_files = [
    ('ui/netguardian.html', 'ui'),
    ('ui/netguardian.css', 'ui'),
    ('ui/netguardian.js', 'ui'),
    ('core/data/oui.tsv.gz', 'core/data'),
]

a = Analysis(
    ['app.py'],
    pathex=['.'],
    binaries=[],
    datas=added_files,
    hiddenimports=[
        'webview',
        'webview.platforms.winforms',
        'webview.platforms.edgechromium',
        'clr_loader',
        'pythonnet',
        'tkinter',
        'ctypes',
        'ctypes.wintypes',
        'core.network_telemetry',
        'core.wlan_engine',
        'core.process_monitor',
        'core.config',
        'core.device_discovery',
        'core.device_bandwidth',
        'core.device_meter',
        'core.secrets',
        'core.router_client',
        'core.history',
        'core.isp_report',
        'core.verdict',
        'core.speed_test',
        'core.router_ai',
        'core.version',
        'core.auto_update',
        'core.maker_lookup',
        'core.app_traffic',
        'core.optimizer',
        'widget.floating_pill',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='NetGuardian',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None
)
