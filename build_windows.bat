@echo off
setlocal
cd /d "%~dp0"

echo === Preparando o mhash ===
if not exist .venv (
    py -3.13 -m venv .venv
    if errorlevel 1 goto erro
)
call .venv\Scripts\activate.bat

python -m pip install -r requirements.txt
if errorlevel 1 goto erro

for %%F in (mhash.png eye-show.png eye-hide.png) do (
    if not exist "%%F" (
        echo Arquivo obrigatorio nao encontrado: %%F
        goto erro
    )
)

python -c "from PIL import Image; Image.open('mhash.png').save('mhash.ico', format='ICO', sizes=[(16,16),(32,32),(48,48),(64,64),(128,128),(256,256)])"
if errorlevel 1 goto erro

set EXCLUDES=--exclude-module PIL --exclude-module numpy --exclude-module sqlite3 --exclude-module unittest --exclude-module pydoc --exclude-module doctest --exclude-module xmlrpc --exclude-module setuptools --exclude-module pkg_resources

python -m PyInstaller --noconfirm --clean --onefile --windowed --name mhash ^
  --icon mhash.ico ^
  --add-data "mhash.png;." ^
  --add-data "eye-show.png;." ^
  --add-data "eye-hide.png;." ^
  %EXCLUDES% mhash_app.py
if errorlevel 1 goto erro

echo.
echo Executavel criado em dist\mhash.exe
pause
exit /b 0

:erro
echo.
echo Ocorreu um erro durante a preparacao ou compilacao.
pause
exit /b 1