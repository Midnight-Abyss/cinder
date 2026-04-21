#!/usr/bin/env python3
"""
MalwareForge Windows Executable Builder
Uses PyInstaller to create standalone Windows executable.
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
    
    # Add spec file if provided
    if spec_file and os.path.exists(spec_file):
        cmd.append(f'--specpath={os.path.dirname(spec_file)}')
        cmd.append(spec_file)
    else:
        # Default options
        cmd.extend([
            '--add-data=core;core',
            '--add-data=ai;ai',
            '--add-data=scanner;scanner',
            '--add-data=isolation;isolation',
            '--add-data=mitigation;mitigation',
            '--add-data=signature_db;.',
            '--hidden-import=yara',
            '--hidden-import=numpy',
            '--hidden-import=torch',
            '--collect-all=yara',
            '--collect-all=numpy',
            '--collect-all=torch',
        ])
    
    # Add main script
    cmd.append('MalwareForge.py')
    
    return cmd


def build_spec_file() -> str:
    """Create PyInstaller spec file for better Windows compatibility."""
    spec_content = '''
# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

a = Analysis(
    ['MalwareForge.py'],
    pathex=[],
    binaries=[],
    datas=[
        ('core', 'core'),
        ('ai', 'ai'),
        ('scanner', 'scanner'),
        ('isolation', 'isolation'),
        ('mitigation', 'mitigation'),
        ('signature_db', 'signature_db'),
    ],
    hiddenimports=[
        'yara',
        'numpy',
        'torch',
        'yaml',
        'PIL',
        'package_info',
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
    [],
    exclude_binaries=True,
    name='MalwareForge',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='MalwareForge',
)
'''
    
    spec_path = 'MalwareForge.spec'
    with open(spec_path, 'w') as f:
        f.write(spec_content)
    
    return spec_path


def check_dependencies():
    """Verify required dependencies are installed."""
    required = ['pyinstaller', 'numpy', 'torch', 'yara']
    missing = []
    
    for package in required:
        try:
            __import__(package.replace('-', '_'))
        except ImportError:
            missing.append(package)
    
    if missing:
        print(f"[!] Missing dependencies: {', '.join(missing)}")
        print("[*] Install with: pip install " + " ".join(missing))
        return False
    
    return True


def create_windows_batch_files():
    """Create helper batch files for Windows."""
    
    # Quick scan batch
    with open('scan.bat', 'w') as f:
        f.write('@echo off\\n')
        f.write('echo MalwareForge Quick Scan\\n')
        f.write('MalwareForge.exe scan %1\\n')
        f.write('pause\\n')
    
    # Deep scan batch
    with open('deep_scan.bat', 'w') as f:
        f.write('@echo off\\n')
        f.write('echo MalwareForge Deep Scan\\n')
        f.write('MalwareForge.exe deep-scan %1\\n')
        f.write('pause\\n')
    
    print("[+] Created helper batch files")


def build_executable():
    """Main build function."""
    print("=" * 60)
    print("MalwareForge Windows Executable Builder")
    print("=" * 60)
    
    # Check dependencies
    if not check_dependencies():
        sys.exit(1)
    
    # Check if main script exists
    if not os.path.exists('MalwareForge.py'):
        print("[!] MalwareForge.py not found in current directory")
        sys.exit(1)
    
    # Create directories if needed
    os.makedirs('dist', exist_ok=True)
    os.makedirs('build', exist_ok=True)
    
    # Build spec file
    print("[*] Creating PyInstaller spec file...")
    spec_file = build_spec_file()
    
    # Run PyInstaller
    print("[*] Building executable (this may take a while)...")
    print("[*] Running PyInstaller...\n")
    
    cmd = get_pyinstaller_cmd(spec_file)
    print(f"[*] Command: {' '.join(cmd)}\n")
    
    try:
        result = subprocess.run(cmd, check=True)
        print("\n[+] Build successful!")
        
        # Create helper files
        create_windows_batch_files()
        
        # Verify output
        exe_path = 'dist/MalwareForge.exe'
        if os.path.exists(exe_path):
            size_mb = os.path.getsize(exe_path) / (1024 * 1024)
            print(f"[+] Executable: {exe_path}")
            print(f"[+] Size: {size_mb:.2f} MB")
        
        print("\n" + "=" * 60)
        print("Build Complete!")
        print("=" * 60)
        print("""
Usage:
  dist/MalwareForge.exe scan <directory>
  dist/MalwareForge.exe deep-scan <directory>
  dist/MalwareForge.exe analyze <file>
  dist/MalwareForge.exe quarantine <file>
  
Note: On first run, the executable will extract files to a temp
directory. For production use, consider using --onefile with
upx compression.
        """)
        
    except subprocess.CalledProcessError as e:
        print(f"\n[!] Build failed with code: {e.returncode}")
        print("[!] Check the error messages above for details")
        sys.exit(1)


if __name__ == '__main__':
    # Change to script directory
    os.chdir(os.path.dirname(os.path.abspath(__file__)) or '.')
    build_executable()
