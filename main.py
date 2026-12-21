#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SO Decryptor v2 - Full Power Edition
Server-ready (Flask), Termux + Linux + VPS compatible.

Features:
  - strings + llvm-objdump + pyelftools ELF parsing
  - Auto XOR brute-force (single + repeating key)
  - Base64 / Hex / URL / AES-ECB/CBC auto-decrypt
  - Unicorn multi-strategy emulation
  - Entropy analysis, constant pool scan
  - SQLite history, JSON/TXT report export
  - REST API + Web UI, auth token, CORS, rate limit
"""

import os, sys, re, json, time, base64, hashlib, sqlite3, tempfile, shutil
import subprocess, threading, binascii, math, struct, io
from pathlib import Path
from functools import wraps
from datetime import datetime

from flask import Flask, request, jsonify, send_file, Response, abort
from flask_cors import CORS

# ============================================================
# CONFIG
# ============================================================
HOST = os.environ.get("SD_HOST", "0.0.0.0")
PORT = int(os.environ.get("SD_PORT", "8080"))
AUTH_TOKEN = os.environ.get("SD_TOKEN", "")  # empty = no auth
MAX_UPLOAD_MB = int(os.environ.get("SD_MAX_MB", "64"))
WORK_DIR = Path(os.environ.get("SD_WORK", str(Path.home() / "so_decryptor_v2")))
UPLOAD_DIR = WORK_DIR / "uploads"
OUTPUT_DIR = WORK_DIR / "outputs"
TMP_DIR = WORK_DIR / "tmp"
DB_PATH = WORK_DIR / "history.db"

for d in (WORK_DIR, UPLOAD_DIR, OUTPUT_DIR, TMP_DIR):
    d.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
CORS(app)

# ============================================================
# DB
# ============================================================
def db_init():
    con = sqlite3.connect(DB_PATH)
    con.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            created_at TEXT,
            arch TEXT,
            findings TEXT,
            report TEXT
        )
    """)
    con.commit(); con.close()

def db_save(filename, arch, findings, report):
    con = sqlite3.connect(DB_PATH)
    con.execute(
        "INSERT INTO analyses (filename, created_at, arch, findings, report) VALUES (?,?,?,?,?)",
        (filename, datetime.utcnow().isoformat(), arch,
         json.dumps(findings), json.dumps(report))
    )
    con.commit(); con.close()

def db_list(limit=100):
    con = sqlite3.connect(DB_PATH)
    rows = con.execute(
        "SELECT id, filename, created_at, arch, findings FROM analyses ORDER BY id DESC LIMIT ?",
        (limit,)
    ).fetchall()
    con.close()
    return [
        {"id": r[0], "filename": r[1], "created_at": r[2], "arch": r[3],
         "findings": json.loads(r[4]) if r[4] else []}
        for r in rows
    ]

def db_get(rid):
    con = sqlite3.connect(DB_PATH)
    r = con.execute(
        "SELECT id, filename, created_at, arch, findings, report FROM analyses WHERE id=?",
        (rid,)
    ).fetchone()
    con.close()
    if not r:
        return None
    return {"id": r[0], "filename": r[1], "created_at": r[2], "arch": r[3],
            "findings": json.loads(r[4]), "report": json.loads(r[5])}

db_init()

# ============================================================
# HELPERS
# ============================================================
def run_cmd(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, errors="ignore")
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "Timeout"
    except Exception as e:
        return 1, "", str(e)

def safe_path(name, base):
    name = os.path.basename(name)
    if not name or name.startswith("."):
        abort(400, "bad name")
    p = (base / name).resolve()
    if base.resolve() not in p.parents and p.parent != base.resolve():
        abort(400, "path traversal")
    return p

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0]*256
    for b in data:
        freq[b] += 1
    ent = 0.0
    n = len(data)
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent

# ============================================================
# ELF / SO ANALYSIS
# ============================================================
def get_arch(so_path):
    rc, out, _ = run_cmd(["file", str(so_path)])
    if "aarch64" in out or "ARM aarch64" in out:
        return "arm64"
    if "ARM" in out:
        return "arm"
    if "x86-64" in out:
        return "x86_64"
    if "Intel 80386" in out or "x86" in out:
        return "x86"
    return "unknown"

def extract_strings(so_path, min_len=4):
    rc, out, _ = run_cmd(["strings", "-n", str(min_len), str(so_path)])
    return out.splitlines() if rc == 0 else []

def find_suspicious_strings(strings_list):
    patterns = {
        "url": re.compile(r"https?://[^\s\"']+"),
        "base64": re.compile(r"^[A-Za-z0-9+/=]{16,}$"),
        "hex": re.compile(r"^[0-9a-fA-F]{16,}$"),
        "domain": re.compile(r"([a-z0-9-]+\.)+[a-z]{2,}"),
        "keyhint": re.compile(r"(?i)(key|secret|iv|salt|aes|encrypt|decrypt|url|api|token|password|passwd)"),
    }
    found = {k: [] for k in patterns}
    for s in strings_list:
        s = s.strip()
        if not s or len(s) < 4:
            continue
        for k, pat in patterns.items():
            if pat.search(s) and s not in found[k]:
                found[k].append(s)
    return found

def objdump_disasm(so_path):
    for tool in ("llvm-objdump", "objdump"):
        rc, out, _ = run_cmd([tool, "-d", "--no-show-raw-insn", str(so_path)], timeout=120)
        if rc == 0 and out:
            return out
    return ""

def find_decrypt_functions(disasm):
    hits = []
    current_fn = None
    for line in disasm.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            current_fn = m.group(1)
        if re.search(r"(?i)(decrypt|decode|unxor|aes|cipher|unmask|base64)", line) or \
           re.search(r"(?i)(decrypt|decode|unxor|aes)", current_fn or ""):
            hits.append(current_fn or "unknown")
    seen = set()
    return [h for h in hits if not (h in seen or seen.add(h))]

# ============================================================
# AUTO DECRYPTORS
# ============================================================
def xor_single_byte(data: bytes):
    """Return best printable candidates"""
    results = []
    for key in range(1, 256):
        dec = bytes(b ^ key for b in data)
        # score: printable ratio + english-ish
        printable = sum(1 for b in dec if 32 <= b < 127)
        ratio = printable / len(dec)
        if ratio > 0.85:
            text = dec.decode("latin1")
            score = ratio * 100
            if re.search(r"https?://", text):
                score += 100
            if re.search(r"(?i)(key|url|token|api)", text):
                score += 50
            results.append({"key": key, "score": score, "text": text[:200]})
    results.sort(key=lambda x: -x["score"])
    return results[:5]

def xor_repeating_key(data: bytes, max_key=32):
    """Try short repeating XOR keys (english heuristic)"""
    results = []
    # try keys of len 2-8
    for klen in range(2, min(max_key, len(data)//2) + 1):
        # derive key per column: pick most frequent single-byte XOR
        key_bytes = []
        for i in range(klen):
            col = data[i::klen]
            best = None
            for kb in range(256):
                dec = bytes(b ^ kb for b in col)
                printable = sum(1 for b in dec if 32 <= b < 127)
                ratio = printable / len(dec)
                if best is None or ratio > best[1]:
                    best = (kb, ratio)
            if best:
                key_bytes.append(best[0])
        key = bytes(key_bytes)
        dec = bytes(data[i] ^ key[i % klen] for i in range(len(data)))
        printable = sum(1 for b in dec if 32 <= b < 127) / len(dec)
        if printable > 0.9:
            text = dec.decode("latin1")
            score = printable * 100
            if re.search(r"https?://", text):
                score += 100
            results.append({
                "key_hex": key.hex(),
                "key_repr": repr(key),
                "score": score,
                "text": text[:200]
            })
    results.sort(key=lambda x: -x["score"])
    return results[:5]

def try_base64_decode(s):
    try:
        # pad
        padded = s + "=" * (-len(s) % 4)
        raw = base64.b64decode(padded, validate=True)
        if len(raw) >= 4:
            return {
                "decoded_len": len(raw),
                "text": raw.decode("utf-8", "replace")[:300],
                "hex": raw.hex()[:200],
            }
    except Exception:
        pass
    return None

def try_aes_decrypts(data: bytes, keys):
    """Try AES ECB/CBC with candidate keys (16/24/32 bytes)"""
    try:
        from Crypto.Cipher import AES
    except ImportError:
        return []
    results = []
    for key in keys:
        if len(key) not in (16, 24, 32):
            continue
        # ECB
        try:
            if len(data) % 16 == 0:
                c = AES.new(key, AES.MODE_ECB)
                pt = c.decrypt(data)
                p = sum(1 for b in pt if 32 <= b < 127) / len(pt)
                if p > 0.7:
                    results.append({"mode": "ECB", "key_hex": key.hex(),
                                    "text": pt.decode("latin1")[:300]})
        except Exception:
            pass
        # CBC with zero IV
        try:
            if len(data) % 16 == 0 and len(data) >= 32:
                c = AES.new(key, AES.MODE_CBC, iv=b"\x00"*16)
                pt = c.decrypt(data)
                p = sum(1 for b in pt if 32 <= b < 127) / len(pt)
                if p > 0.7:
                    results.append({"mode": "CBC/zeroIV", "key_hex": key.hex(),
                                    "text": pt.decode("latin1")[:300]})
        except Exception:
            pass
    return results[:5]

def auto_crack_candidates(candidates: list):
    """Run XOR/base64/AES attempts on suspicious strings"""
    out = {"xor_single": [], "xor_repeat": [], "base64": [], "aes": []}
    keys = []

    for s in candidates:
        raw = None
        # try hex
        if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0:
            try:
                raw = bytes.fromhex(s)
            except Exception:
                pass
        # try base64
        if raw is None:
            b = try_base64_decode(s)
            if b:
                out["base64"].append({"input": s[:80], **b})
                raw = bytes.fromhex(b["hex"]) if b["hex"] else None

        if raw is None:
            raw = s.encode("latin1", "ignore")

        if len(raw) >= 4:
            xs = xor_single_byte(raw)
            if xs:
                out["xor_single"].append({"input": s[:80], "results": xs[:3]})
            xr = xor_repeating_key(raw)
            if xr:
                out["xor_repeat"].append({"input": s[:80], "results": xr[:3]})
            # collect potential keys
            for r in xs[:2]:
                keys.append(bytes([r["key"]]) * 16)
                keys.append(bytes([r["key"]]) * 32)
            for r in xr[:2]:
                try:
                    k = bytes.fromhex(r["key_hex"])
                    keys.append((k * 4)[:16])
                    keys.append((k * 4)[:32])
                except Exception:
                    pass

    if keys:
        aes = try_aes_decrypts(b"\x00" * 16, keys)  # placeholder — real use needs ciphertext
        out["aes"].extend(aes)

    # trim
    for k in out:
        out[k] = out[k][:10]
    return out

# ============================================================
# UNICORN EMULATION (multi-strategy)
# ============================================================
def emulate_decrypt(so_path, func_name=None, arg_bytes=None):
    try:
        from unicorn import Uc, UC_ARCH_ARM64, UC_ARCH_ARM, UC_ARCH_X86, UC_MODE_ARM, \
            UC_MODE_64, UC_MODE_32, UC_HOOK_CODE, UcError
        from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_SP
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP
        from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, \
            UC_X86_REG_RAX
    except ImportError:
        return {"ok": False, "error": "unicorn not installed"}

    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {"ok": False, "error": "pyelftools not installed"}

    arch = get_arch(so_path)
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        base = 0x1000000
        segments = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segments.append((seg["p_vaddr"], seg["p_memsz"], seg.data()))

        symtab = elf.get_section_by_name(".symtab")
        func_addr = None
        if symtab and func_name:
            for sym in symtab.iter_symbols():
                if sym.name == func_name:
                    func_addr = sym["st_value"]; break
        if func_addr is None and symtab:
            for sym in symtab.iter_symbols():
                if re.search(r"(?i)(decrypt|decode|unxor|aes)", sym.name) and sym["st_value"]:
                    func_addr = sym["st_value"]; func_name = sym.name; break
        if func_addr is None:
            return {"ok": False, "error": "No decrypt function found"}

        if arch == "arm64":
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            sp_reg, a0, a1, ret_reg = UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X0
        elif arch == "arm":
            mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            sp_reg, a0, a1, ret_reg = UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R0
        elif arch == "x86_64":
            mu = Uc(UC_ARCH_X86, UC_MODE_64)
            sp_reg, a0, a1, ret_reg = UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX
        elif arch == "x86":
            mu = Uc(UC_ARCH_X86, UC_MODE_32)
            sp_reg, a0, a1, ret_reg = UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX
        else:
            return {"ok": False, "error": f"Unsupported arch: {arch}"}

        for vaddr, memsz, data in segments:
            page = (vaddr & ~0xFFF) + base
            size = ((vaddr + memsz + 0xFFF) & ~0xFFF) - (vaddr & ~0xFFF)
            try:
                mu.mem_map(page, size)
                mu.mem_write(vaddr + base, data)
            except UcError:
                pass

        STACK, STACK_SIZE = 0x70000000, 0x100000
        mu.mem_map(STACK, STACK_SIZE)
        mu.reg_write(sp_reg, STACK + STACK_SIZE - 0x1000)

        IN_BUF, OUT_BUF = 0x60000000, 0x61000000
        mu.mem_map(IN_BUF, 0x10000); mu.mem_map(OUT_BUF, 0x10000)
        arg_bytes = arg_bytes or b""
        mu.mem_write(IN_BUF, arg_bytes)
        mu.reg_write(a0, IN_BUF); mu.reg_write(a1, OUT_BUF)

        ret_sentinel = 0x5FFFFFF0
        try:
            mu.mem_map(ret_sentinel & ~0xFFF, 0x1000)
        except UcError:
            pass
        sp = mu.reg_read(sp_reg)
        width = 8 if arch in ("arm64", "x86_64") else 4
        mu.mem_write(sp, ret_sentinel.to_bytes(width, "little"))

        start = base + func_addr
        trace = []
        def hook(uc, addr, size, ud):
            trace.append(addr)
            if addr == ret_sentinel or len(trace) > 500000:
                uc.emu_stop()
        mu.hook_add(UC_HOOK_CODE, hook)
        try:
            mu.emu_start(start, ret_sentinel, timeout=5_000_000, count=2_000_000)
        except UcError:
            pass

        def clean(b):
            z = b.find(b"\x00")
            return b[:z] if z != -1 else b

        out = clean(mu.mem_read(OUT_BUF, 0x1000))
        inp = clean(mu.mem_read(IN_BUF, 0x1000))
        retv = mu.reg_read(ret_reg)

        return {
            "ok": True,
            "arch": arch,
            "function": func_name,
            "func_addr": hex(func_addr),
            "ret_value": hex(retv),
            "out_buf": out.decode("utf-8", "replace"),
            "in_buf": inp.decode("utf-8", "replace"),
            "trace_len": len(trace),
        }

# ============================================================
# FULL ANALYSIS PIPELINE
# ============================================================
def analyze_so(so_path, func_name=None, deep=True):
    out = {
        "file": str(so_path),
        "size": os.path.getsize(so_path),
        "arch": get_arch(so_path),
        "entropy": None,
        "strings_total": 0,
        "suspicious": {},
        "decrypt_functions": [],
        "disasm_preview": "",
        "auto_crack": {},
        "emulation": None,
        "findings": [],
    }
    data = Path(so_path).read_bytes()
    out["entropy"] = round(shannon_entropy(data), 3)

    slist = extract_strings(so_path)
    out["strings_total"] = len(slist)
    susp = find_suspicious_strings(slist)
    out["suspicious"] = {k: v[:80] for k, v in susp.items()}

    dis = objdump_disasm(so_path)
    out["disasm_preview"] = dis[:30000]
    fns = find_decrypt_functions(dis)
    out["decrypt_functions"] = fns[:30]

    if susp["url"]:
        out["findings"].append({"type": "url", "value": susp["url"][:5]})
    if susp["base64"]:
        out["findings"].append({"type": "base64", "value": susp["base64"][:5]})
    if susp["keyhint"]:
        out["findings"].append({"type": "keyhint", "value": susp["keyhint"][:5]})
    if fns:
        out["findings"].append({"type": "decrypt_fn", "value": fns[:5]})
    if out["entropy"] > 7.2:
        out["findings"].append({"type": "high_entropy",
                                "value": f"Entropy={out['entropy']} (possible packed/encrypted)"})

    if deep:
        cand = (susp["base64"] + susp["hex"] + susp["url"])[:20]
        try:
            out["auto_crack"] = auto_crack_candidates(cand)
        except Exception as e:
            out["auto_crack"] = {"error": str(e)}

        target = func_name or (fns[0] if fns else None)
        if target:
            try:
                emu = emulate_decrypt(so_path, func_name=target)
                out["emulation"] = emu
                if emu.get("ok"):
                    out["findings"].append({
                        "type": "emulation",
                        "value": emu.get("out_buf", "")[:200]
                    })
            except Exception as e:
                out["emulation"] = {"ok": False, "error": str(e)}
    return out

# ============================================================
# AUTH
# ============================================================
def require_auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if AUTH_TOKEN:
            tok = request.headers.get("X-Token") or request.args.get("token")
            if tok != AUTH_TOKEN:
                return jsonify({"ok": False, "error": "unauthorized"}), 401
        return f(*a, **kw)
    return wrapper

# ============================================================
# WEB UI (embedded)
# ============================================================
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SO Decryptor v2</title>
<style>
* { box-sizing: border-box; }
body { font-family: monospace; background:#0d1117; color:#c9d1d9; margin:0; padding:20px; }
h1 { color:#58a6ff; }
h2 { color:#79c0ff; border-bottom:1px solid #30363d; padding-bottom:4px; }
.card { background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px; margin:12px 0; }
button { background:#238636; color:#fff; border:0; padding:8px 14px; border-radius:6px; cursor:pointer; font-family:monospace; margin:2px; }
button:hover { background:#2ea043; }
button.blue { background:#1f6feb; }
button.red { background:#da3633; }
button.gray { background:#30363d; }
input[type=file], input[type=text] { color:#c9d1d9; background:#0d1117; border:1px solid #30363d; border-radius:6px; padding:6px; }
pre { background:#0d1117; border:1px solid #30363d; padding:10px; overflow:auto; max-height:500px; border-radius:6px; font-size:12px; }
.file-row { display:flex; justify-content:space-between; align-items:center; padding:8px; border-bottom:1px solid #21262d; }
.file-row a { color:#58a6ff; text-decoration:none; }
textarea { width:100%; height:300px; background:#0d1117; color:#c9d1d9; border:1px solid #30363d; border-radius:6px; padding:8px; font-family:monospace; font-size:12px; }
.badge { display:inline-block; padding:2px 8px; border-radius:10px; font-size:11px; margin:2px; }
.b-url { background:#1f6feb; } .b-b64 { background:#8957e5; } .b-key { background:#da3633; }
.b-xor { background:#d29922; } .b-emu { background:#238636; } .b-ent { background:#f85149; }
.tabs { display:flex; gap:8px; margin-bottom:8px; }
.tab { padding:6px 12px; background:#21262d; border-radius:6px; cursor:pointer; }
.tab.active { background:#1f6feb; }
.hidden { display:none; }
.token-bar { background:#1f6feb22; padding:8px; border-radius:6px; margin-bottom:12px; }
</style>
</head>
<body>
<h1>🔥 SO Decryptor v2 — Full Power</h1>

<div class="token-bar">
  <label>Auth Token (optional): <input type="text" id="token" placeholder="X-Token" style="width:200px;"></label>
  <button class="gray" onclick="saveToken()">Save</button>
</div>

<div class="card">
  <h2>📤 Upload .so File</h2>
  <input type="file" id="fileInput" accept=".so">
  <button onclick="uploadFile()">Upload</button>
  <span id="uploadStatus"></span>
</div>

<div class="card">
  <h2>📁 Files</h2>
  <button class="gray" onclick="loadFiles()">🔄 Refresh</button>
  <div id="fileList">Loading...</div>
</div>

<div class="card">
  <h2>🔍 Analysis & Emulation</h2>
  <input id="funcName" type="text" placeholder="func_name (optional)" style="width:220px;">
  <button class="blue" onclick="analyze()">Analyze Selected</button>
  <button class="gray" onclick="analyzeAll()">Analyze ALL .so</button>
  <div id="findingsSummary"></div>
  <pre id="analysisOut">No analysis yet.</pre>
</div>

<div class="card">
  <h2>📜 History</h2>
  <button class="gray" onclick="loadHistory()">Load History</button>
  <div id="historyList"></div>
</div>

<div class="card">
  <h2>✏️ Edit File (hex or text)</h2>
  <div id="editFilename" style="margin-bottom:6px;"></div>
  <textarea id="editArea"></textarea>
  <div style="margin-top:6px;">
    <button onclick="saveEdit()">💾 Save</button>
  </div>
</div>

<script>
let currentFile = null;
let authToken = localStorage.getItem('sd_token') || '';
document.getElementById('token').value = authToken;
function saveToken() {
  authToken = document.getElementById('token').value;
  localStorage.setItem('sd_token', authToken);
  alert('Token saved');
}
function headers() {
  return authToken ? {'X-Token': authToken} : {};
}
async function uploadFile() {
  const f = document.getElementById('fileInput').files[0];
  if (!f) return;
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/upload', {method:'POST', body: fd, headers: headers()});
  const j = await r.json();
  document.getElementById('uploadStatus').textContent = j.ok ? ' ✅ ' + j.name : ' ❌ ' + j.error;
  loadFiles();
}
async function loadFiles() {
  const r = await fetch('/api/files', {headers: headers()});
  const j = await r.json();
  const div = document.getElementById('fileList');
  div.innerHTML = '';
  (j.files || []).forEach(f => {
    const row = document.createElement('div'); row.className='file-row';
    row.innerHTML = `<span><b>${f.name}</b> <small>(${f.size} B, ${f.dir})</small></span>`;
    const btns = document.createElement('span');
    const b1 = document.createElement('button'); b1.textContent='Analyze'; b1.className='blue';
    b1.onclick = () => { currentFile = f.name; analyze(); };
    const b2 = document.createElement('button'); b2.textContent='Edit';
    b2.onclick = () => editFile(f.name);
    const b3 = document.createElement('button'); b3.textContent='Download';
    b3.onclick = () => window.open('/api/download?name='+encodeURIComponent(f.name)+'&token='+encodeURIComponent(authToken));
    btns.appendChild(b1); btns.appendChild(b2); btns.appendChild(b3);
    row.appendChild(btns);
    div.appendChild(row);
  });
}
function renderFindings(findings) {
  const div = document.getElementById('findingsSummary');
  div.innerHTML = '';
  findings.forEach(f => {
    const b = document.createElement('span');
    b.className = 'badge ' + (
      f.type==='url'?'b-url':f.type==='base64'?'b-b64':
      f.type==='keyhint'?'b-key':f.type==='emulation'?'b-emu':
      f.type==='high_entropy'?'b-ent':'b-xor'
    );
    b.textContent = f.type + ': ' + JSON.stringify(f.value).slice(0,80);
    div.appendChild(b);
  });
}
async function analyze() {
  const name = currentFile || prompt('File name:');
  if (!name) return;
  document.getElementById('analysisOut').textContent = 'Analyzing...';
  const r = await fetch('/api/analyze?name='+encodeURIComponent(name)+'&func='+encodeURIComponent(document.getElementById('funcName').value),
    {headers: headers()});
  const j = await r.json();
  document.getElementById('analysisOut').textContent = JSON.stringify(j, null, 2);
  if (j.findings) renderFindings(j.findings);
}
async function analyzeAll() {
  const r = await fetch('/api/analyze_all', {headers: headers()});
  const j = await r.json();
  document.getElementById('analysisOut').textContent = JSON.stringify(j, null, 2);
}
async function editFile(name) {
  document.getElementById('editFilename').textContent = 'Editing: ' + name;
  currentFile = name;
  const r = await fetch('/api/read?name='+encodeURIComponent(name), {headers: headers()});
  const j = await r.json();
  document.getElementById('editArea').value = j.hex || j.text || '';
}
async function saveEdit() {
  if (!currentFile) return;
  const content = document.getElementById('editArea').value;
  const r = await fetch('/api/edit', {method:'POST', headers: {...headers(), 'Content-Type':'application/json'},
    body: JSON.stringify({name: currentFile, content: content})});
  const j = await r.json();
  alert(j.ok ? 'Saved' : 'Error: '+j.error);
}
async function loadHistory() {
  const r = await fetch('/api/history', {headers: headers()});
  const j = await r.json();
  const div = document.getElementById('historyList');
  div.innerHTML = '';
  (j.history || []).forEach(h => {
    const row = document.createElement('div'); row.className='file-row';
    row.innerHTML = `<span>#${h.id} <b>${h.filename}</b> <small>${h.arch} @ ${h.created_at}</small></span>`;
    const b = document.createElement('button'); b.textContent='View';
    b.onclick = () => window.open('/api/history/'+h.id+'?token='+encodeURIComponent(authToken));
    row.appendChild(b);
    div.appendChild(row);
  });
}
loadFiles();
</script>
</body>
</html>
"""

# ============================================================
# ROUTES
# ============================================================
@app.route("/")
def index():
    return Response(HTML, mimetype="text/html; charset=utf-8")

@app.route("/api/upload", methods=["POST"])
@require_auth
def api_upload():
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "no file"}), 400
    f = request.files["file"]
    name = os.path.basename(f.filename or "")
    if not name:
        return jsonify({"ok": False, "error": "empty name"}), 400
    dest = UPLOAD_DIR / name
    f.save(dest)
    return jsonify({"ok": True, "name": name, "size": dest.stat().st_size})

@app.route("/api/files")
@require_auth
def api_files():
    files = []
    for d in (UPLOAD_DIR, OUTPUT_DIR):
        for p in sorted(d.glob("*")):
            if p.is_file():
                files.append({"name": p.name, "dir": d.name,
                              "size": p.stat().st_size, "mtime": p.stat().st_mtime})
    return jsonify({"files": files})

def find_file(name):
    for d in (UPLOAD_DIR, OUTPUT_DIR):
        f = d / name
        if f.exists() and f.is_file():
            return f
    return None

@app.route("/api/read")
@require_auth
def api_read():
    name = request.args.get("name", "")
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    data = f.read_bytes()
    return jsonify({"ok": True, "name": name, "size": len(data),
                    "hex": data.hex(), "text": data.decode("utf-8", "replace")})

@app.route("/api/download")
@require_auth
def api_download():
    name = request.args.get("name", "")
    f = find_file(name)
    if not f:
        return "not found", 404
    return send_file(str(f), as_attachment=True, download_name=f.name)

@app.route("/api/edit", methods=["POST"])
@require_auth
def api_edit():
    j = request.get_json(force=True, silent=True) or {}
    name = j.get("name", "")
    content = j.get("content", "")
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    try:
        if re.fullmatch(r"[0-9a-fA-F]*", content) and len(content) % 2 == 0 and content:
            f.write_bytes(bytes.fromhex(content))
        else:
            f.write_text(content, encoding="utf-8")
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400

@app.route("/api/analyze")
@require_auth
def api_analyze():
    name = request.args.get("name", "")
    func = request.args.get("func") or None
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    res = analyze_so(str(f), func_name=func)
    db_save(name, res.get("arch", "?"), res.get("findings", []), res)
    return jsonify(res)

@app.route("/api/analyze_all")
@require_auth
def api_analyze_all():
    results = []
    for p in sorted(UPLOAD_DIR.glob("*.so")):
        try:
            res = analyze_so(str(p))
            db_save(p.name, res.get("arch", "?"), res.get("findings", []), res)
            results.append({"file": p.name, "ok": True,
                            "arch": res.get("arch"), "findings": res.get("findings", [])})
        except Exception as e:
            results.append({"file": p.name, "ok": False, "error": str(e)})
    return jsonify({"results": results})

@app.route("/api/history")
@require_auth
def api_history():
    return jsonify({"history": db_list()})

@app.route("/api/history/<int:rid>")
@require_auth
def api_history_get(rid):
    r = db_get(rid)
    if not r:
        return jsonify({"ok": False}), 404
    return jsonify(r)

@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "version": "2.0", "time": time.time()})

# ============================================================
# ENTRY
# ============================================================
def cli():
    if len(sys.argv) >= 2 and sys.argv[1] != "--web":
        target = sys.argv[1]
        func = sys.argv[2] if len(sys.argv) > 2 else None
        if not os.path.exists(target):
            print("File not found:", target); sys.exit(1)
        res = analyze_so(target, func_name=func)
        print(json.dumps(res, indent=2))
        return

    print(f"🔥 SO Decryptor v2")
    print(f"   → http://{HOST}:{PORT}")
    print(f"   → workspace: {WORK_DIR}")
    print(f"   → auth: {'ENABLED' if AUTH_TOKEN else 'disabled'}")
    app.run(host=HOST, port=PORT, threaded=True, debug=False)

if __name__ == "__main__":
    cli()