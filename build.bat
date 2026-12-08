@echo off
REM Chay tren Windows 10/11 co Python 3.12 64-bit.
python -m pip install --upgrade pip
python -m pip install -r requirements.txt || goto :err
python -m PyInstaller --noconfirm --onedir --name KySoPDF ^
  --collect-all pyhanko --collect-all pyhanko_certvalidator --collect-all pkcs11 ^
  --collect-all certifi --collect-all reportlab --collect-all uharfbuzz --collect-all fontTools ^
  --hidden-import pkcs11._pkcs11 agent.py || goto :err
copy /Y config.json dist\KySoPDF\config.json
copy /Y index.html dist\KySoPDF\index.html
echo Xong. Chay dist\KySoPDF\KySoPDF.exe
pause
exit /b 0
:err
echo Co loi, xem thong bao phia tren.
pause
exit /b 1
