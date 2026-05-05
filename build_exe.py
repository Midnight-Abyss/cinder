#!/usr/bin/env python3
"""
MalwareForge Windows Executable Builder
Uses PyInstaller to create standalone Windows executable.
Supports both CLI and Interactive TUI modes.
"""

import os
import sys
import shutil
import subprocess
from pathlib import Path


def get_pyinstaller_cmd(spec_file: str = None) -> list:
    """Build PyInstaller command."""
    cmd = [
        'pyinstaller',
        '--name=MalwareForge',
        '--onefile',
        '--console',
        '--clean',
        '--noconfirm',
    ]

    if spec_file and os.path.exists(spec_file):
        cmd.append(f'--specpath={os.path.dirname(spec_file)}')
        cmd.append(spec_file)
    else:
        cmd.extend([
            '--add-data=core;core',
            '--add-data=ai;ai',
            '--add-data=scanner;scanner',
            '--add-data=isolation;isolation',
            '--add-data=mitigation;mitigation',
            '--add-data=signature_db;signature_db',
            '--add-data=ui;ui',
            '--hidden-import=yara',
            '--hidden-import=numpy',
            '--hidden-import=torch',
            '--hidden-import=rich',
            '--collect-all=yara',
            '--collect-all=numpy',
            '--collect-all=torch',
        ])

    cmd.append('MalwareForge.py')
    return cmd


def build_spec_file() -> str:
    """Create PyInstaller spec file."""
    spec_content = '''# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

block_cipher = None

datas, binaries, hiddenimports = [], [], []

# Collect all for heavy dependencies
for pkg in ['yara', 'numpy', 'torch', 'PIL']:
    try:
        _d, _b, _h = collect_all(pkg)
        datas.extend(_d); binaries.extend(_b); hiddenimports.extend(_h)
    except:
        pass

a = Analysis(
    ['MalwareForge.py'],
    pathex=[],
    binaries=binaries,
    datas=[
        ('core', 'core'),
        ('ai', 'ai'),
        ('scanner', 'scanner'),
        ('isolation', 'isolation'),
        ('mitigation', 'mitigation'),
        ('signature_db', 'signature_db'),
        ('ui', 'ui'),
    ],
    hiddenimports=hiddenimports + [
        'yara', 'numpy', 'torch', 'rich', 'yaml',
        'PIL', 'cryptography', 'tqdm', 'python_magic'
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='MalwareForge',
    debug=False,
    strip=False,
    upx=True,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    name='MalwareForge',
)
'''
    spec_path = 'MalwareForge.spec'
    with open(spec_path, 'w') as f:
        f.write(spec_content)
    return spec_path


def check_dependencies():
    """Verify required dependencies."""
    required = ['pyinstaller', 'numpy', 'torch', 'yara', 'rich']
    missing = []
    for package in required:
        try:
            __import__(package.replace('-', '_'))
        except ImportError:
            import shutil
            if package == 'pyinstaller':
                if not shutil.which('pyinstaller'):
                    missing.append(package)
            else:
                missing.append(package)
    if missing:
        print(f"[!] Missing: {', '.join(missing)}")
        print("[*] pip install " + " ".join(missing))
        return False
    return True


def build_executable():
    print("=" * 60)
    print("MalwareForge Windows Executable Builder")
    print("=" * 60)

    if not check_dependencies():
        sys.exit(1)

    if not os.path.exists('MalwareForge.py'):
        print("[!] MalwareForge.py not found")
        sys.exit(1)

    os.makedirs('dist', exist_ok=True)
    os.makedirs('build', exist_ok=True)

    print("[*] Creating PyInstaller spec...")
    spec_file = build_spec_file()

    print("[*] Running PyInstaller...\n")
    cmd = get_pyinstaller_cmd(spec_file)
    print(f"[*] {' '.join(cmd)}\n")
    try:
        # When spec file is provided, don't use CLI args (they conflict)
        subprocess.run(['pyinstaller', '--clean', '--noconfirm', spec_file], check=True)
        print("\n[+] Build successful!")

        exe_path = 'dist/MalwareForge.exe'
        if os.path.exists(exe_path):
            size_mb = os.path.getsize(exe_path) / (1024 * 1024)
            print(f"[+] Executable: {exe_path}")
            print(f"[+] Size: {size_mb:.2f} MB")

        print("""
Usage:
  dist/MalwareForge.exe analyze <file>
  dist/MalwareForge.exe scan <directory>
  dist/MalwareForge.exe list-quarantine
  dist/MalwareForge.exe restore <id>
  dist/MalwareForge.exe remediate
  dist/MalwareForge.exe dashboard
  dist/MalwareForge.exe  (interactive mode)
""")
    except subprocess.CalledProcessError as e:
        print(f"\n[!] Build failed: {e.returncode}")
        sys.exit(1)


if __name__ == '__main__':
    os.chdir(os.path.dirname(os.path.abspath(__file__)) or '.')
    build_executable()
