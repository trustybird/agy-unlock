@echo off
REM Build agysha.exe (needs Python 3.8+ and pip)
python -m pip install --quiet pyinstaller
python -m PyInstaller --noconfirm --onefile --console --name agysha --noupx patcher.py
echo.
echo Done: dist\agysha.exe
echo Upload it to GitHub Release manually, do not commit binaries.
