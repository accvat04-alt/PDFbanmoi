# -*- coding: utf-8 -*-
"""
KySoPDF agent - ban viet lai cho Windows 7 (Python 3.8).
Chay:  python agent.py     (hoac KySoPDF.exe sau khi build)
Mo trinh duyet: http://127.0.0.1:8765
Giao thuc API giu nguyen nhu ban cu de dung lai index.html.
"""
import io
import json
import os
import sys
import threading
import time
import traceback
import webbrowser
from datetime import datetime, timezone

from flask import Flask, jsonify, request, send_file, make_response

# ---------------------------------------------------------------- cau hinh
def base_dir():
    # Khi dong goi bang PyInstaller, file nam canh .exe
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


BASE = base_dir()
DEFAULTS = {
    "pkcs11_lib": "auto",
    "port": 8765,
    "font_path": r"C:\Windows\Fonts\arial.ttf",
    "timestamp_url": "",
    "use_raw_mechanism": False,
    "stamp_show_dn": True,
    "stamp_style": "card",           # "card" = the "CHU KY SO HOP LE" (mau moi); "foxit" = giong Foxit Reader; "classic" = kieu cu
    "font_bold_path": r"C:\\Windows\\Fonts\\arialbd.ttf",   # font dam (neu thieu se tu tim arialbd.ttf canh font_path)
    "stamp_issuer_text": "Tổ chức cung cấp dịch vụ chứng thực chữ ký số công cộng",  # dong "Chung thu so:" tren the
    "stamp_logo": "",                # (tuy chon) duong dan file logo PNG lam chim mo ben trai, vi du C:\\KySoPDF\\logo.png
    "stamp_logo_opacity": 0.15,
    "stamp_default_reason": "I am the author of this document",
    "stamp_footer": "",              # dong cuoi tuy chon, de trong neu khong can
    "open_browser": True,
    "open_url": "",
}


def load_config():
    cfg = dict(DEFAULTS)
    path = os.path.join(BASE, "config.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8-sig") as f:
            cfg.update(json.load(f))
    return cfg


CFG = load_config()

# Cac ten DLL PKCS#11 pho bien cua token CA tai Viet Nam (chua kiem chung het,
# neu khong tu tim thay thi dien duong dan DLL vao "pkcs11_lib" trong config.json)
CANDIDATE_DLLS = [
    "viettel-ca_v6.dll",     # Viettel-CA (uu tien)
    "viettel-ca_v5.dll",
    "viettel-ca.dll",
    "eTPKCS11.dll",          # SafeNet eToken (mot so token Viettel dung loai nay)
    "vnpt-ca_csp11.dll",     # VNPT-CA
    "VNPT-CA_v34.dll",
    "BkavCA.dll",            # Bkav
    "eps2003csp11.dll",      # ePass2003 (Feitian)
    "ShuttleCsp11_3003.dll", # CA2
    "SignatureP11.dll",      # FPT-CA
    "ngp11v211.dll",
    "wdpkcs.dll",            # WatchData
    "cmp11.dll",
    "asepkcs.dll",
    "OcsPKCS11.dll",
]


def candidate_paths():
    """Tra ve danh sach moi DLL PKCS#11 co the dung (theo thu tu uu tien)."""
    cfg_path = CFG.get("pkcs11_lib", "auto")
    if cfg_path and cfg_path.lower() != "auto":
        return [cfg_path] if os.path.exists(cfg_path) else []
    import glob
    windir = os.environ.get("WINDIR", r"C:\Windows")
    folders = [os.path.join(windir, "System32"), os.path.join(windir, "SysWOW64")]
    result = []
    for folder in folders:
        for name in CANDIDATE_DLLS:
            p = os.path.join(folder, name)
            if os.path.exists(p):
                result.append(p)
    # DLL Viettel o System32/SysWOW64 va thu muc Token Agent/Token Manager
    pf = [os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")]
    for folder in folders:
        result += sorted(glob.glob(os.path.join(folder, "*viettel*.dll")))
    for base in pf:
        if base:
            result += sorted(glob.glob(os.path.join(base, "Viettel*", "viettel*.dll")), reverse=True)
    seen, out = set(), []
    for p in result:
        k = os.path.normcase(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def _probe_child(path, outfile):
    """Chay trong tien trinh con: nap DLL va ghi so token ra file JSON."""
    res = {"n": 0, "err": None, "labels": []}
    try:
        import pkcs11
        lib = pkcs11.lib(path)
        slots = list(lib.get_slots(token_present=True))
        res["n"] = len(slots)
        for sl in slots:
            try:
                res["labels"].append(sl.get_token().label.strip())
            except Exception:
                pass
    except Exception as e:
        res["err"] = str(e)
    with open(outfile, "w", encoding="utf-8") as f:
        json.dump(res, f)


def probe(path):
    """Thu tung DLL trong tien trinh rieng (python-pkcs11 chi nap duoc 1 DLL / tien trinh).
    Tra ve (so_token, thong_bao_loi)."""
    import subprocess
    import tempfile
    fd, outfile = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        if getattr(sys, "frozen", False):
            cmd = [sys.executable, "--probe", path, outfile]
        else:
            cmd = [sys.executable, os.path.abspath(__file__), "--probe", path, outfile]
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        try:
            subprocess.run(cmd, timeout=40, creationflags=flags)
        except subprocess.TimeoutExpired:
            return 0, "het thoi gian cho (DLL bi treo)"
        try:
            with open(outfile, "r", encoding="utf-8") as f:
                res = json.load(f)
        except Exception:
            return 0, "tien trinh thu DLL bi loi/crash (thuong do sai 32/64-bit)"
        return res.get("n", 0), res.get("err")
    finally:
        try:
            os.remove(outfile)
        except OSError:
            pass


_LIB_CACHE = {}


def find_pkcs11_lib():
    """Chon DLL dau tien thay token. Ket qua duoc nho lai sau lan dau co token."""
    cands = candidate_paths()
    if not cands:
        return None
    if len(cands) == 1:
        return cands[0]
    cached = _LIB_CACHE.get("path")
    if cached and cached in cands:
        return cached
    for p in cands:
        n, _ = probe(p)
        if n:
            _LIB_CACHE["path"] = p
            return p
    return cands[0]


# ---------------------------------------------------------------- app
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
TOKEN_LOCK = threading.Lock()  # PKCS#11 khong an toan da luong
PORT = int(CFG["port"])
ALLOWED_HOSTS = {"127.0.0.1:%d" % PORT, "localhost:%d" % PORT}


@app.before_request
def guard():
    # Chan trang web la goi vao agent (de lo PIN / ky trom) va DNS-rebinding.
    host = request.headers.get("Host", "")
    if host not in ALLOWED_HOSTS:
        return jsonify(error="Host khong hop le."), 403
    origin = request.headers.get("Origin")
    if origin:
        ok = {"http://" + h for h in ALLOWED_HOSTS} | set(CFG.get("allowed_origins", []))
        if origin not in ok:
            return jsonify(error="Nguon goi khong duoc phep."), 403


@app.after_request
def headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    origin = request.headers.get("Origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
    return resp


def err(msg, code=400):
    return jsonify(error=msg), code


@app.route("/")
def index():
    p = os.path.join(BASE, "index.html")
    if not os.path.exists(p):
        return ("Thieu file index.html canh agent. Hay chep index.html vao thu muc: " + BASE, 500)
    return send_file(p, mimetype="text/html")


@app.route("/api/status")
def status():
    return jsonify(ok=True, version="win7-1.1")


# ---------------------------------------------------------------- PKCS#11
def open_lib():
    import pkcs11
    path = find_pkcs11_lib()
    if not path:
        raise RuntimeError(
            "Khong tim thay thu vien PKCS#11 cua token. Cai driver token, hoac ghi duong dan "
            "file DLL vao muc pkcs11_lib trong config.json.")
    return pkcs11.lib(path), path


def iter_certs(lib):
    """Duyet moi slot co token, tra ve (slot, token, cert_obj) khong can PIN."""
    from pkcs11 import Attribute, ObjectClass
    for slot in lib.get_slots(token_present=True):
        token = slot.get_token()
        with token.open() as session:
            for obj in session.get_objects({Attribute.CLASS: ObjectClass.CERTIFICATE}):
                yield slot, token, obj


def parse_cert(obj):
    from pkcs11 import Attribute
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    der = bytes(obj[Attribute.VALUE])
    cert = x509.load_der_x509_certificate(der)
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    cn = cn_attrs[0].value if cn_attrs else cert.subject.rfc4514_string()
    not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    try:
        cid = bytes(obj[Attribute.ID])
    except Exception:
        cid = b""
    try:
        label = obj[Attribute.LABEL] or ""
    except Exception:
        label = ""
    return {
        "id": cid.hex(),
        "label": label,
        "cn": cn,
        "not_after": not_after.isoformat(),
        "expired": not_after < datetime.now(timezone.utc),
    }


@app.route("/api/certs")
def certs():
    with TOKEN_LOCK:
        try:
            lib, _ = open_lib()
            out, seen = [], set()
            for _slot, _token, obj in iter_certs(lib):
                c = parse_cert(obj)
                key = (c["id"], c["label"])
                if key in seen:
                    continue
                seen.add(key)
                out.append(c)
            return jsonify(certs=out)
        except Exception as e:
            traceback.print_exc()
            return err(str(e), 500)


@app.route("/api/diagnose")
def diagnose():
    steps = []

    def add(ok, name, detail):
        steps.append({"ok": ok, "name": name, "detail": detail})

    add(True, "Agent", "Dang chay (Python %s)." % sys.version.split()[0])
    path = find_pkcs11_lib()
    if not path:
        add(False, "Thu vien token", "Khong thay file DLL PKCS#11. Cai driver token hoac dien pkcs11_lib trong config.json.")
        return jsonify(steps=steps)
    add(True, "Thu vien token", path)
    with TOKEN_LOCK:
        import struct
        add(True, "Python", "%d-bit. DLL token phai cung %d-bit." % (struct.calcsize("P") * 8, struct.calcsize("P") * 8))
        for p in candidate_paths():
            n, e = probe(p)
            if e:
                add(False, "Thu DLL", "%s -> loi: %s" % (p, e))
            else:
                add(n > 0, "Thu DLL", "%s -> thay %d token" % (p, n))
        try:
            import pkcs11
            lib = pkcs11.lib(path)
            add(True, "Nap thu vien", "Nap DLL thanh cong.")
        except Exception as e:
            add(False, "Nap thu vien", "%s. Neu Python 64-bit thi DLL token cung phai 64-bit (va nguoc lai)." % e)
            return jsonify(steps=steps)
        try:
            slots = list(lib.get_slots(token_present=True))
            if not slots:
                add(False, "Token", "Khong thay token. Cam USB token roi thu lai.")
                return jsonify(steps=steps)
            add(True, "Token", "; ".join(s.get_token().label.strip() for s in slots))
            n = sum(1 for _ in iter_certs(lib))
            add(n > 0, "Chung thu", "Tim thay %d chung thu." % n if n else "Token khong co chung thu.")
        except Exception as e:
            add(False, "Doc token", str(e))
    return jsonify(steps=steps)


# ---------------------------------------------------------------- ky
# ---------------------------------------------------------------- giao dien chu ky kieu Foxit
_OID_SHORT = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "S",
    "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "E",
}


def cert_dn_and_cn(cert_der):
    """Tra ve (CN, DN) theo thu tu RDN trong chung thu, dinh dang giong Foxit:
    C=VN, L=AN GIANG, CN=..., OID.0.9.2342.19200300.100.1.1=MST:..."""
    from cryptography import x509
    cert = x509.load_der_x509_certificate(cert_der)
    cn, parts = "", []
    for rdn in cert.subject.rdns:
        for a in rdn:
            dotted = a.oid.dotted_string
            name = _OID_SHORT.get(dotted, "OID." + dotted)
            if dotted == "2.5.4.3" and not cn:
                cn = a.value
            parts.append("%s=%s" % (name, a.value))
    return cn, ", ".join(parts)


def _wrap(text, font, size, width):
    """Ngat dong theo khoang trang; neu mot tu dai hon khung (vd OID...=MST:...) thi cat theo ky tu."""
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfbase.pdfmetrics import stringWidth
    out = []
    for ln in simpleSplit(text, font, size, width):
        while stringWidth(ln, font, size) > width and len(ln) > 1:
            k = len(ln)
            while k > 1 and stringWidth(ln[:k], font, size) > width:
                k -= 1
            out.append(ln[:k])
            ln = ln[k:]
        out.append(ln)
    return out


def _fit_lines(paragraphs, font, width, height, max_size, min_size, leading=1.18):
    """Chon co chu lon nhat (<= max_size) de cac doan van xuat hien vua khung width x height."""
    size = max_size
    while size >= min_size:
        lines = []
        for p in paragraphs:
            lines += _wrap(p, font, size, width) if p else [""]
        if len(lines) * size * leading <= height:
            return size, lines
        size -= 0.25
    lines = []
    for p in paragraphs:
        lines += _wrap(p, font, min_size, width) if p else [""]
    return min_size, lines


def build_foxit_appearance(path, w, h, signer_name, dn, reason, location, when):
    """Ve khung chu ky (PDF 1 trang kich thuoc w x h) giong Foxit:
    ben trai: ten don vi (CN) chu to, can giua; ben phai: chi tiet chu nho."""
    from reportlab.pdfgen import canvas
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    font_path = CFG.get("font_path")
    if not font_path or not os.path.exists(font_path):
        raise RuntimeError("Khong thay font %s (can font co dau tieng Viet, vi du Arial)." % font_path)
    if "KsFont" not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont("KsFont", font_path))
    FONT = "KsFont"

    pad = max(2.0, min(w, h) * 0.04)
    split = w * 0.46                      # ranh gioi trai / phai
    left_w = split - pad * 1.5
    right_x = split + pad * 0.5
    right_w = w - right_x - pad

    c = canvas.Canvas(path, pagesize=(w, h))

    # chim mo (logo) tuy chon, nam sau ten don vi
    logo = CFG.get("stamp_logo")
    if logo and os.path.exists(logo):
        try:
            c.saveState()
            c.setFillAlpha(float(CFG.get("stamp_logo_opacity", 0.15)))
            side = min(split - pad, h - 2 * pad)
            c.drawImage(logo, (split - side) / 2.0, (h - side) / 2.0, side, side,
                        preserveAspectRatio=True, mask="auto")
            c.restoreState()
        except Exception:
            traceback.print_exc()

    # ---- ben trai: ten to
    size, lines = _fit_lines([signer_name], FONT, left_w, h - 2 * pad, max_size=h * 0.30, min_size=5, leading=1.15)
    lead = size * 1.15
    y = h / 2.0 + (len(lines) * lead) / 2.0 - size * 0.85
    c.setFillColorRGB(0, 0, 0)
    c.setFont(FONT, size)
    for ln in lines:
        c.drawCentredString(pad + left_w / 2.0, y, ln)
        y -= lead

    # ---- ben phai: chi tiet
    paras = [
        "Digitally signed by %s" % signer_name,
        "DN: %s" % dn,
        "Reason: %s" % reason,
        "Location: %s" % (location if location and location != "-" else ""),
        "Date: %s" % when,
    ]
    if CFG.get("stamp_footer"):
        paras.append(CFG["stamp_footer"])
    size, lines = _fit_lines(paras, FONT, right_w, h - 2 * pad, max_size=11, min_size=3.5, leading=1.15)
    lead = size * 1.15
    y = h - pad - size * 0.85
    c.setFont(FONT, size)
    for ln in lines:
        c.drawString(right_x, y, ln)
        y -= lead

    c.showPage()
    c.save()


# ---------------------------------------------------------------- mau chu ky dang the (card)
_CARD_W, _CARD_H = 775.0, 310.0     # he toa do thiet ke cua mau (ti le ~ 2.5 : 1)
_NAVY = (0.145, 0.220, 0.545)
_NAVY_TEXT = (0.10, 0.17, 0.45)
_GREEN = (0.10, 0.55, 0.30)
_GREEN_SOFT = (0.90, 0.97, 0.92)
_GREY = (0.45, 0.50, 0.58)


def _tax_code_from_dn(dn):
    """Lay ma so thue tu DN, vd 'OID.0.9.2342.19200300.100.1.1=MST:5200898982-019' -> '5200898982-019'."""
    import re
    m = re.search(r"MST:\s*([0-9\-]+)", dn or "")
    if m:
        return m.group(1)
    m = re.search(r"(?:UID|0\.9\.2342\.19200300\.100\.1\.1)=\s*(?:MST:)?\s*([0-9\-]{8,})", dn or "")
    return m.group(1) if m else ""


def parse_sign_time(text):
    """Nhan chuoi tu o 'Ngay ky' (YYYY-MM-DDTHH:MM[:SS]) -> datetime co mui gio may.
    Rong / sai dinh dang -> gio hien tai."""
    now = datetime.now().astimezone()
    text = (text or "").strip()
    if not text:
        return now
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
                "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=now.tzinfo)
        except ValueError:
            continue
    return now


def format_sign_time(dt):
    """08/12/2026 20:16:16 +07:00"""
    off = dt.utcoffset()
    mins = int(off.total_seconds() // 60) if off else 0
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return dt.strftime("%d/%m/%Y %H:%M:%S ") + "%s%02d:%02d" % (sign, mins // 60, mins % 60)


def _register_card_fonts():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    reg = CFG.get("font_path")
    if not reg or not os.path.exists(reg):
        raise RuntimeError("Khong thay font %s (can font co dau tieng Viet, vi du Arial)." % reg)
    bold = CFG.get("font_bold_path") or ""
    if not bold or not os.path.exists(bold):
        guess = os.path.join(os.path.dirname(reg), "arialbd.ttf")
        bold = guess if os.path.exists(guess) else reg
    names = pdfmetrics.getRegisteredFontNames()
    if "KsReg" not in names:
        pdfmetrics.registerFont(TTFont("KsReg", reg))
    if "KsBold" not in names:
        pdfmetrics.registerFont(TTFont("KsBold", bold))
    return "KsReg", "KsBold"


def _icon_document_seal(c, x, y, s):
    """Bieu tuong tai lieu + con dau + but + o khoa. (x, y) la goc duoi-trai, s = canh o vuong. Toa do y huong len."""
    c.saveState()
    c.translate(x, y)
    c.scale(s / 100.0, s / 100.0)
    c.setStrokeColorRGB(*_NAVY)
    c.setFillColorRGB(1, 1, 1)
    c.setLineWidth(3.2)
    c.setLineJoin(1)
    # to giay co goc gap
    p = c.beginPath()
    p.moveTo(14, 4); p.lineTo(14, 96); p.lineTo(58, 96); p.lineTo(76, 78); p.lineTo(76, 4); p.close()
    c.drawPath(p, stroke=1, fill=1)
    p = c.beginPath()
    p.moveTo(58, 96); p.lineTo(58, 78); p.lineTo(76, 78)
    c.drawPath(p, stroke=1, fill=0)
    # con dau tron co sao
    c.setFillColorRGB(0.90, 0.94, 1.0)
    c.circle(38, 66, 13, stroke=1, fill=1)
    c.setLineWidth(2.2)
    c.circle(38, 66, 8.5, stroke=1, fill=0)
    c.setLineWidth(2.6)
    p = c.beginPath()
    p.moveTo(33, 66); p.lineTo(37, 61.5); p.lineTo(44, 70)
    c.drawPath(p, stroke=1, fill=0)
    # cac dong chu gia lap
    c.setLineWidth(2.2)
    for yy, x2 in ((42, 64), (33, 64), (24, 46)):
        c.line(24, yy, x2, yy)
    # chu ky nguech ngoac
    c.setLineWidth(2.4)
    p = c.beginPath()
    p.moveTo(24, 14); p.curveTo(30, 24, 34, 6, 40, 14); p.curveTo(44, 19, 48, 11, 54, 15)
    c.drawPath(p, stroke=1, fill=0)
    # but
    c.setFillColorRGB(*_NAVY)
    c.setLineWidth(2.6)
    p = c.beginPath()
    p.moveTo(60, 30); p.lineTo(94, 64); p.lineTo(88, 70); p.lineTo(54, 36); p.close()
    c.drawPath(p, stroke=1, fill=1)
    c.setFillColorRGB(1, 1, 1)
    p = c.beginPath()
    p.moveTo(54, 36); p.lineTo(60, 30); p.lineTo(52, 27); p.close()
    c.drawPath(p, stroke=1, fill=1)
    # o khoa
    c.setFillColorRGB(*_NAVY)
    c.setStrokeColorRGB(*_NAVY)
    c.roundRect(78, 8, 20, 17, 3, stroke=0, fill=1)
    c.setLineWidth(3)
    c.setFillColorRGB(1, 1, 1)
    p = c.beginPath()
    p.moveTo(82, 25); p.lineTo(82, 31); p.curveTo(82, 39, 94, 39, 94, 31); p.lineTo(94, 25)
    c.drawPath(p, stroke=1, fill=0)
    c.setFillColorRGB(1, 1, 1)
    c.circle(88, 16.5, 2.2, stroke=0, fill=1)
    c.restoreState()


def _tick(c, cx, cy, r, fill_rgb, tick_rgb=(1, 1, 1), lw=2.0):
    c.saveState()
    c.setFillColorRGB(*fill_rgb)
    c.circle(cx, cy, r, stroke=0, fill=1)
    c.setStrokeColorRGB(*tick_rgb)
    c.setLineWidth(lw)
    c.setLineCap(1)
    c.setLineJoin(1)
    p = c.beginPath()
    p.moveTo(cx - r * 0.45, cy - r * 0.02)
    p.lineTo(cx - r * 0.1, cy - r * 0.38)
    p.lineTo(cx + r * 0.50, cy + r * 0.32)
    c.drawPath(p, stroke=1, fill=0)
    c.restoreState()


def _small_lock(c, x, y, s, rgb):
    c.saveState()
    c.setFillColorRGB(*rgb)
    c.setStrokeColorRGB(*rgb)
    c.roundRect(x, y, s, s * 0.78, s * 0.12, stroke=0, fill=1)
    c.setLineWidth(s * 0.14)
    p = c.beginPath()
    p.moveTo(x + s * 0.22, y + s * 0.78)
    p.lineTo(x + s * 0.22, y + s * 0.98)
    p.curveTo(x + s * 0.22, y + s * 1.40, x + s * 0.78, y + s * 1.40, x + s * 0.78, y + s * 0.98)
    p.lineTo(x + s * 0.78, y + s * 0.78)
    c.drawPath(p, stroke=1, fill=0)
    c.restoreState()


def build_card_appearance(path, w, h, signer_name, tax_code, when_str, issuer_text):
    """Ve khung chu ky dang the 'CHU KY SO HOP LE' (PDF 1 trang w x h), tuong ung mau trong anh."""
    from reportlab.pdfgen import canvas
    from reportlab.pdfbase.pdfmetrics import stringWidth
    REG, BOLD = _register_card_fonts()

    c = canvas.Canvas(path, pagesize=(w, h))
    # he toa do thiet ke: goc tren-trai, y huong xuong -> doi sang y huong len cua PDF
    k = min(w / _CARD_W, h / _CARD_H)
    ox, oy = (w - _CARD_W * k) / 2.0, (h - _CARD_H * k) / 2.0
    c.translate(ox, oy)
    c.scale(k, k)

    def Y(top):          # tu "toa do tu tren xuong" sang toa do PDF
        return _CARD_H - top

    # --- the nen
    bw = 5.0
    c.setLineWidth(bw)
    c.setStrokeColorRGB(*_NAVY)
    c.setFillColorRGB(0.955, 0.972, 0.995)
    c.roundRect(bw / 2, bw / 2, _CARD_W - bw, _CARD_H - bw, 24, stroke=1, fill=1)

    # --- cot trai: bieu tuong + nhan "DA KY SO"
    icon = 118.0
    _icon_document_seal(c, 26, Y(52) - icon, icon)
    pill_w, pill_h = 100.0, 26.0
    px, py = 26 + (icon - pill_w) / 2.0 + 2, Y(206) - pill_h / 2.0
    c.setFillColorRGB(*_GREEN_SOFT)
    c.setStrokeColorRGB(*_GREEN)
    c.setLineWidth(1.4)
    c.roundRect(px, py, pill_w, pill_h, 7, stroke=1, fill=1)
    _tick(c, px + 14, py + pill_h / 2.0, 7.5, _GREEN, lw=1.7)
    c.setFillColorRGB(*_GREEN)
    c.setFont(BOLD, 12.5)
    c.drawString(px + 27, py + 8.2, "ĐÃ KÝ SỐ")

    # --- cot phai
    x0 = 190.0
    x1 = _CARD_W - 26.0
    rw = x1 - x0

    # tieu de + nhan o goc phai
    badge_txt = "CHỮ KÝ SỐ HỢP LỆ"
    bsize = 11.5
    bw_txt = stringWidth(badge_txt, BOLD, bsize)
    badge_w, badge_h = bw_txt + 40, 27.0
    bx, by = x1 - badge_w, Y(56) - badge_h / 2.0 + 2
    title = "CHỮ KÝ SỐ HỢP LỆ / VERIFIED DIGITAL SIGNATURE"
    tsize = 19.5
    while tsize > 8 and stringWidth(title, BOLD, tsize) > (bx - x0 - 12):
        tsize -= 0.25
    c.setFillColorRGB(*_NAVY_TEXT)
    c.setFont(BOLD, tsize)
    c.drawString(x0, Y(62), title)
    c.setFillColorRGB(*_GREEN_SOFT)
    c.setStrokeColorRGB(*_GREEN)
    c.setLineWidth(1.4)
    c.roundRect(bx, by, badge_w, badge_h, 7, stroke=1, fill=1)
    _tick(c, bx + 16, by + badge_h / 2.0, 7.5, _GREEN, lw=1.7)
    c.setFillColorRGB(*_GREEN)
    c.setFont(BOLD, bsize)
    c.drawString(bx + 30, by + 9, badge_txt)

    # duong ke duoi tieu de
    c.setStrokeColorRGB(0.80, 0.84, 0.92)
    c.setLineWidth(1.2)
    c.line(x0, Y(84), x1, Y(84))

    # ten don vi (toi da 2 dong, tu thu nho neu qua dai)
    name_top, name_bot = 98.0, 168.0
    avail_h = name_bot - name_top
    size, lines = _fit_lines([signer_name.upper()], BOLD, rw, avail_h, max_size=33, min_size=12, leading=1.2)
    lead = size * 1.2
    ytxt = Y(name_top) - size * 0.95
    c.setFillColorRGB(0.05, 0.08, 0.16)
    c.setFont(BOLD, size)
    for ln in lines:
        c.drawString(x0, ytxt, ln)
        ytxt -= lead

    # ba dong chi tiet: nhan thuong + gia tri dam
    rows = [
        ("Mã số thuế (Tax Code): ", tax_code or "-"),
        ("Ngày ký (Signing time): ", when_str),
        ("Chứng thư số: ", issuer_text),
    ]
    fsz = 18.0
    for _lbl, val in rows:       # thu nho neu dong nao dai qua khung
        while fsz > 7 and stringWidth(_lbl, REG, fsz) + stringWidth(val, BOLD, fsz) > rw:
            fsz -= 0.25
    ry = 196.0
    for lbl, val in rows:
        c.setFillColorRGB(0.12, 0.14, 0.20)
        c.setFont(REG, fsz)
        c.drawString(x0, Y(ry), lbl)
        c.setFont(BOLD, fsz)
        c.setFillColorRGB(0.04, 0.06, 0.12)
        c.drawString(x0 + stringWidth(lbl, REG, fsz), Y(ry), val)
        ry += fsz * 1.5

    # dong cuoi
    _tick(c, x0 + 10, Y(282) + 4, 10, (0.20, 0.62, 0.38), lw=2.0)
    foot = "Chữ ký số hợp lệ, được xác thực và bảo mật bởi CA"
    fs = 15.0
    while fs > 7 and stringWidth(foot, REG, fs) > rw - 60:
        fs -= 0.25
    c.setFillColorRGB(0.2, 0.22, 0.30)
    c.setFont(REG, fs)
    c.drawString(x0 + 28, Y(282), foot)
    _small_lock(c, x0 + 28 + stringWidth(foot, REG, fs) + 12, Y(282) - 1, 13, _GREY)

    c.showPage()
    c.save()


def sign_time_str():
    """Dinh dang giong Foxit: 2026.10.06 11:01:25 +07'00'"""
    now = datetime.now().astimezone()
    off = now.utcoffset()
    mins = int(off.total_seconds() // 60) if off else 0
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return now.strftime("%Y.%m.%d %H:%M:%S ") + "%s%02d'%02d'" % (sign, mins // 60, mins % 60)


def build_foxit_stamp_style(pdf_path):
    """Dung PDF ve san (pdf_path) lam nen toan bo khung chu ky."""
    from pyhanko.stamp import TextStampStyle
    from pyhanko.pdf_utils.content import ImportedPdfPage
    kwargs = dict(
        stamp_text=" ",
        border_width=0,
        background=ImportedPdfPage(pdf_path),
        background_opacity=1.0,
    )
    try:
        from pyhanko.pdf_utils.layout import SimpleBoxLayoutRule, AxisAlignment, Margins, InnerScaling
        kwargs["background_layout"] = SimpleBoxLayoutRule(
            x_align=AxisAlignment.ALIGN_MID, y_align=AxisAlignment.ALIGN_MID,
            margins=Margins.uniform(0), inner_content_scaling=InnerScaling.STRETCH_FILL)
    except Exception:
        traceback.print_exc()
    return TextStampStyle(**kwargs)


def build_stamp_style():
    from pyhanko.stamp import TextStampStyle
    from pyhanko.pdf_utils.text import TextBoxStyle
    from pyhanko.pdf_utils.font.opentype import GlyphAccumulatorFactory

    font_path = CFG.get("font_path")
    if not font_path or not os.path.exists(font_path):
        raise RuntimeError("Khong thay font %s (can font co dau tieng Viet, vi du Arial)." % font_path)
    font = GlyphAccumulatorFactory(font_path, font_size=9)
    lines = ["Ký bởi: %(signer)s", "Ngày ký: %(ts)s"]
    if True:
        lines.append("Lý do: %(reason)s")
        lines.append("Nơi ký: %(location)s")
    return TextStampStyle(
        stamp_text="\n".join(lines),
        text_box_style=TextBoxStyle(font=font, font_size=9),
        border_width=1,
        timestamp_format="%d/%m/%Y %H:%M:%S",
    )


@app.route("/api/sign", methods=["POST"])
def sign():
    f = request.files.get("pdf")
    if not f:
        return err("Chua co file PDF.")
    try:
        page = int(request.form["page"])
        box = tuple(float(v) for v in request.form["box"].split(","))
        if len(box) != 4:
            raise ValueError
    except Exception:
        return err("Vi tri khung ky khong hop le.")
    cert_id = request.form.get("cert_id", "")
    cert_label = request.form.get("cert_label", "")
    pin = request.form.get("pin", "")
    style = str(CFG.get("stamp_style", "card")).lower()
    use_card = style == "card"
    use_foxit = style == "foxit" or use_card      # ca hai kieu deu dung anh ve san lam nen
    default_reason = CFG.get("stamp_default_reason") if use_foxit else "Tôi đồng ý nội dung hợp đồng"
    # Ngay gio hien thi tren khung chu ky: de trong = gio hien tai, hoac nguoi dung tu nhap
    shown_time = parse_sign_time(request.form.get("sign_time", ""))
    reason = request.form.get("reason", "").strip() or default_reason
    location = request.form.get("location", "").strip() or "-"
    if not pin:
        return err("Chua nhap ma PIN.")

    pdf_bytes = f.read()
    with TOKEN_LOCK:
        try:
            import pkcs11
            from pkcs11 import exceptions as p11x
            from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
            from pyhanko.sign import signers, fields
            from pyhanko.sign.pkcs11 import PKCS11Signer

            lib, _ = open_lib()
            target_slot, target_der = None, b""
            for slot, _token, obj in iter_certs(lib):
                c = parse_cert(obj)
                if c["id"] == cert_id and c["label"] == cert_label:
                    target_slot = slot
                    from pkcs11 import Attribute as _A
                    target_der = bytes(obj[_A.VALUE])
                    break
            if target_slot is None:
                return err("Khong tim thay chung thu tren token. Bam 'Lam moi' roi thu lai.")

            token = target_slot.get_token()
            writer = IncrementalPdfFileWriter(io.BytesIO(pdf_bytes), strict=False)
            field_name = "Sig_%d" % int(time.time() * 1000)
            meta = signers.PdfSignatureMetadata(
                field_name=field_name, reason=reason, location=location, md_algorithm="sha256")

            timestamper = None
            if CFG.get("timestamp_url"):
                from pyhanko.sign.timestamps import HTTPTimeStamper
                timestamper = HTTPTimeStamper(CFG["timestamp_url"])

            kwargs = dict(use_raw_mechanism=bool(CFG.get("use_raw_mechanism")))
            if cert_id:
                kwargs.update(cert_id=bytes.fromhex(cert_id), key_id=bytes.fromhex(cert_id))
            else:
                kwargs.update(cert_label=cert_label)

            with token.open(user_pin=pin) as session:
                signer = PKCS11Signer(session, **kwargs)
                tmp_appearance = None
                if use_foxit:
                    import tempfile
                    signer_cn, signer_dn = cert_dn_and_cn(target_der)
                    fd, tmp_appearance = tempfile.mkstemp(suffix=".pdf")
                    os.close(fd)
                    bw_, bh_ = abs(box[2] - box[0]), abs(box[3] - box[1])
                    if use_card:
                        build_card_appearance(
                            tmp_appearance, bw_, bh_, signer_cn, _tax_code_from_dn(signer_dn),
                            format_sign_time(shown_time), CFG.get("stamp_issuer_text", ""))
                    else:
                        build_foxit_appearance(
                            tmp_appearance, bw_, bh_, signer_cn, signer_dn, reason, location,
                            shown_time.strftime("%Y.%m.%d %H:%M:%S ") + format_sign_time(shown_time)[-6:].replace(":", "'") + "'")
                    stamp_style = build_foxit_stamp_style(tmp_appearance)
                else:
                    stamp_style = build_stamp_style()
                pdf_signer = signers.PdfSigner(
                    meta, signer=signer, timestamper=timestamper,
                    stamp_style=stamp_style,
                    new_field_spec=fields.SigFieldSpec(
                        sig_field_name=field_name, on_page=page - 1, box=box))
                out = io.BytesIO()
                try:
                    pdf_signer.sign_pdf(
                        writer, output=out,
                        appearance_text_params={"reason": reason, "location": location})
                finally:
                    if tmp_appearance:
                        try:
                            os.remove(tmp_appearance)
                        except OSError:
                            pass
            out.seek(0)
            resp = make_response(out.read())
            resp.headers["Content-Type"] = "application/pdf"
            return resp
        except Exception as e:
            name = type(e).__name__
            if name in ("PinIncorrect", "PinInvalid", "PinLenRange"):
                return err("Mã PIN không đúng. Kiểm tra lại, tránh nhập sai nhiều lần vì token sẽ bị khóa.", 401)
            if name == "PinLocked":
                return err("Token đã bị khóa do nhập sai PIN quá số lần. Liên hệ nhà cung cấp chữ ký số để mở khóa.", 403)
            traceback.print_exc()
            return err("Ký thất bại: %s: %s" % (name, e), 500)


# ---------------------------------------------------------------- main
def main():
    url = CFG.get("open_url") or "http://127.0.0.1:%d" % PORT
    print("KySoPDF (Windows 7) dang chay tai %s" % url)
    print("Giu cua so nay mo trong luc ky. Dong cua so de tat chuong trinh.")
    if CFG.get("open_browser"):
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=PORT, threaded=False, use_reloader=False)


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--probe":
        _probe_child(sys.argv[2], sys.argv[3])
    else:
        main()
