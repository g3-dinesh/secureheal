#!/usr/bin/env python3
"""
Windows dependency installer for SecureHeal Enhanced Security System
Run this script as administrator for best results
"""

import subprocess
import sys
import os
import urllib.request
import zipfile
import tempfile
from pathlib import Path

def run_command(command, description):
    """Run a command and handle errors"""
    print(f"\n🔧 {description}...")
    try:
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
        print(f"✅ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ {description} failed: {e}")
        print(f"Error output: {e.stderr}")
        return False

def check_admin():
    """Check if running as administrator"""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def install_visual_cpp_build_tools():
    """Install Visual C++ Build Tools if needed"""
    print("\n📦 Checking for Visual C++ Build Tools...")
    
    # Check if already installed
    vs_paths = [
        r"C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools",
        r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools",
        r"C:\Program Files\Microsoft Visual Studio\2019\Community",
        r"C:\Program Files\Microsoft Visual Studio\2022\Community"
    ]
    
    for path in vs_paths:
        if os.path.exists(path):
            print("✅ Visual C++ Build Tools found")
            return True
    
    print("⚠️  Visual C++ Build Tools not found")
    print("Please install Visual Studio Build Tools from:")
    print("https://visualstudio.microsoft.com/visual-cpp-build-tools/")
    print("Or install Visual Studio Community Edition")
    
    return False

def install_yara_windows():
    """Install YARA for Windows"""
    print("\n🛡️  Installing YARA for Windows...")
    
    try:
        # Try pip install first
        if run_command("pip install yara-python", "Installing YARA via pip"):
            return True
    except:
        pass
    
    # If pip fails, try manual installation
    print("📥 Attempting manual YARA installation...")
    
    yara_url = "https://github.com/VirusTotal/yara/releases/download/v4.3.2/yara-4.3.2-2150-win64.zip"
    
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            zip_path = os.path.join(temp_dir, "yara.zip")
            
            print("Downloading YARA...")
            urllib.request.urlretrieve(yara_url, zip_path)
            
            print("Extracting YARA...")
            with zipfile.ZipFile(zip_path, 'r') as zip_ref:
                zip_ref.extractall(temp_dir)
            
            # Copy to system directory
            yara_dir = r"C:\yara"
            os.makedirs(yara_dir, exist_ok=True)
            
            # Copy files
            import shutil
            for file in os.listdir(temp_dir):
                if file.endswith(('.exe', '.dll')):
                    src = os.path.join(temp_dir, file)
                    dst = os.path.join(yara_dir, file)
                    shutil.copy2(src, dst)
            
            # Add to PATH
            current_path = os.environ.get('PATH', '')
            if yara_dir not in current_path:
                os.system(f'setx PATH "%PATH%;{yara_dir}"')
            
            print("✅ YARA installed manually")
            return True
            
    except Exception as e:
        print(f"❌ Manual YARA installation failed: {e}")
        return False

def main():
    """Main installation function"""
    print("🚀 SecureHeal Enhanced Security System - Windows Installer")
    print("=" * 60)
    
    if not check_admin():
        print("⚠️  Warning: Not running as administrator")
        print("Some installations may fail. Consider running as administrator.")
        print()
    
    # Check Python version
    if sys.version_info < (3, 7):
        print("❌ Python 3.7 or higher is required")
        sys.exit(1)
    
    print(f"✅ Python {sys.version} detected")
    
    # Upgrade pip
    run_command("python -m pip install --upgrade pip", "Upgrading pip")
    
    # Install Visual C++ Build Tools check
    install_visual_cpp_build_tools()
    
    # Core dependencies
    dependencies = [
        ("pymongo", "MongoDB Python driver"),
        ("flask", "Flask web framework"),
        ("requests", "HTTP library"),
        ("python-magic-bin", "File type detection (Windows)"),
        ("pefile", "PE file analysis"),
        ("rarfile", "RAR archive support"),
        ("py7zr", "7-Zip archive support"),
        ("cryptography", "Cryptographic functions"),
        ("pillow", "Image processing"),
        ("python-dateutil", "Date utilities")
    ]
    
    print("\n📦 Installing core dependencies...")
    failed_packages = []
    
    for package, description in dependencies:
        if not run_command(f"pip install {package}", f"Installing {package} ({description})"):
            failed_packages.append(package)
    
    # Special handling for YARA
    if not install_yara_windows():
        failed_packages.append("yara-python")
    
    # Install development dependencies
    dev_dependencies = [
        ("pytest", "Testing framework"),
        ("pytest-cov", "Coverage testing")
    ]
    
    print("\n🧪 Installing development dependencies...")
    for package, description in dev_dependencies:
        run_command(f"pip install {package}", f"Installing {package} ({description})")
    
    # Summary
    print("\n" + "=" * 60)
    print("📋 Installation Summary")
    print("=" * 60)
    
    if failed_packages:
        print(f"❌ Failed to install: {', '.join(failed_packages)}")
        print("\nManual installation may be required for:")
        for package in failed_packages:
            if package == "yara-python":
                print(f"  • {package}: Download from https://github.com/VirusTotal/yara/releases")
            else:
                print(f"  • {package}: Try 'pip install {package}' manually")
    else:
        print("✅ All dependencies installed successfully!")
    
    print("\n🔧 Additional Setup Steps:")
    print("1. Ensure MongoDB is installed and running")
    print("2. Configure your Flask application")
    print("3. Run the test suite: python security_checks.py")
    
    print("\n📚 Documentation:")
    print("• File upload security: Enhanced with YARA rules and PE analysis")
    print("• Account blocking: Automatic blocking for post-login attacks")
    print("• Rate limiting: Progressive penalties for abuse")
    
    print("\n🎉 Installation completed!")

if __name__ == "__main__":
    main()
