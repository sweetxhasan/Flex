#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SO Decryptor Pro v3
- .rodata section ONLY (per requirement)
- Auto-decrypt strings (XOR single/repeating, base64, hex chain)
- Unicorn emulation of decrypt functions
- Edit .rodata string → rebuild .so → download
- Premium mobile-first UI
"""

import os, sys, re, json, base64, math, subprocess
from pathlib import Path

from flask import Flask, request, jsonify, send_file, Response
from flask_cors import CORS

# ============ CONFIG ============
HOST = os.environ.get("SD_HOST", "0.0.0.0")
PORT = int(os.environ.get("SD_PORT", "8080"))
AUTH_TOKEN = os.environ.get("SD_TOKEN", "")
MAX_MB = int(os.environ.get("SD_MAX_MB", "128"))
WORK = Path(os.environ.get("SD_WORK", str(Path.home() / "so_decryptor_v3")))
UPLOADS = WORK / "uploads"
OUTPUTS = WORK / "outputs"
for d in (UPLOADS, OUTPUTS):
    d.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
CORS(app)

# ============ UTILS ============
def run_cmd(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="ignore")
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"missing: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", str(e)

def get_arch(so_path):
    rc, out, _ = run_cmd(["file", str(so_path)])
    if "aarch64" in out: return "arm64"
    if "ARM" in out: return "arm"
    if "x86-64" in out: return "x86_64"
    if "x86" in out or "80386" in out: return "x86"
    return "unknown"

def safe_name(name):
    name = os.path.basename(name or "")
    if not name or name.startswith(".") or "/" in name or "\\" in name:
        return None
    return name

# ============ .rodata EXTRACTION ============
def get_rodata_info(so_path):
    from elftools.elf.elffile import ELFFile
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        sec = None
        for cand in [".rodata", ".rodata.str1.1", ".rodata.str1.4", ".rodata.str1.8"]:
            s = elf.get_section_by_name(cand)
            if s:
                sec = s
                break
        if not sec:
            for s in elf.iter_sections():
                if s.name.startswith(".rodata"):
                    sec = s
                    break
        if not sec:
            raise ValueError("No .rodata section found in this file")
        return {
            "section_name": sec.name,
            "file_offset": sec["sh_offset"],
            "size": sec["sh_size"],
            "vaddr": sec["sh_addr"],
            "data": sec.data(),
        }

def extract_strings(rodata_data, file_offset, min_len=4):
    strings = []
    n = len(rodata_data)
    i = 0
    while i < n:
        if 32 <= rodata_data[i] < 127:
            start = i
            while i < n and 32 <= rodata_data[i] < 127:
                i += 1
            length = i - start
            if length >= min_len:
                text = rodata_data[start:i].decode("latin1")
                has_null = (i < n and rodata_data[i] == 0)
                # expansion room = consecutive null bytes after string
                room = 0
                pos = i
                while pos < n and rodata_data[pos] == 0:
                    room += 1
                    pos += 1
                max_length = length + room - 1 if room > 0 else length - 1
                strings.append({
                    "section_offset": start,
                    "file_offset": file_offset + start,
                    "length": length,
                    "max_length": max(0, max_length),
                    "has_null": has_null,
                    "text": text,
                })
        else:
            i += 1
    return strings

# ============ PATCHING ============
def patch_string(so_path, file_offset, old_len, has_null, new_bytes, out_path):
    data = bytearray(Path(so_path).read_bytes())
    end_pos = file_offset + len(new_bytes)
    if end_pos > len(data):
        raise ValueError("new bytes exceed file size")
    data[file_offset:end_pos] = new_bytes
    if len(new_bytes) < old_len:
        data[end_pos:file_offset + old_len] = b"\x00" * (old_len - len(new_bytes))
    if has_null and end_pos < len(data):
        data[end_pos] = 0
    Path(out_path).write_bytes(data)
    return True

# ============ AUTO-CRACK ============
def xor_single(data):
    res = []
    for k in range(1, 256):
        dec = bytes(b ^ k for b in data)
        p = sum(1 for b in dec if 32 <= b < 127) / len(dec)
        if p > 0.85:
            text = dec.decode("latin1")
            score = p * 100
            if re.search(r"https?://", text): score += 100
            if re.search(r"(?i)(url|api|token|key)", text): score += 50
            res.append({"key_hex": f"{k:02x}", "score": round(score, 1), "text": text[:300]})
    res.sort(key=lambda x: -x["score"])
    return res[:5]

def xor_repeat(data):
    res = []
    for klen in range(2, min(9, max(3, len(data) // 2))):
        key = []
        for i in range(klen):
            col = data[i::klen]
            best = None
            for kb in range(256):
                dec = bytes(b ^ kb for b in col)
                p = sum(1 for b in dec if 32 <= b < 127) / len(dec)
                if best is None or p > best[1]:
                    best = (kb, p)
            if best: key.append(best[0])
        kb_bytes = bytes(key)
        dec = bytes(data[i] ^ kb_bytes[i % klen] for i in range(len(data)))
        p = sum(1 for b in dec if 32 <= b < 127) / len(dec)
        if p > 0.9:
            text = dec.decode("latin1")
            score = p * 100
            if re.search(r"https?://", text): score += 100
            res.append({"key_hex": kb_bytes.hex(), "key_repr": repr(kb_bytes),
                        "score": round(score, 1), "text": text[:300]})
    res.sort(key=lambda x: -x["score"])
    return res[:5]

def try_b64(s):
    try:
        padded = s + "=" * (-len(s) % 4)
        raw = base64.b64decode(padded, validate=True)
        if len(raw) >= 4:
            return {"decoded_len": len(raw),
                    "text": raw.decode("utf-8", "replace")[:300],
                    "raw": raw}
    except Exception:
        pass
    return None

def auto_crack(s):
    out = {"input_preview": s[:120], "input_len": len(s), "candidates": []}

    # hex chain
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0 and len(s) >= 8:
        try:
            raw = bytes.fromhex(s)
            out["candidates"].append({"method": "hex_decode", "score": 95,
                                     "text": raw.decode("latin1", "replace")[:300]})
            for r in xor_single(raw)[:2]:
                out["candidates"].append({"method": f"hex+xor_{r['key_hex']}",
                                         "score": r["score"], "text": r["text"]})
        except Exception:
            pass

    # base64 chain
    b = try_b64(s)
    if b:
        out["candidates"].append({"method": "base64", "score": 90, "text": b["text"]})
        try:
            for r in xor_single(b["raw"])[:2]:
                out["candidates"].append({"method": f"b64+xor_{r['key_hex']}",
                                         "score": r["score"], "text": r["text"]})
        except Exception:
            pass

    # xor on raw
    raw = s.encode("latin1", "ignore")
    if len(raw) >= 4:
        for r in xor_single(raw)[:3]:
            out["candidates"].append({"method": f"xor_{r['key_hex']}",
                                     "score": r["score"], "text": r["text"]})
        for r in xor_repeat(raw)[:3]:
            out["candidates"].append({"method": f"xor_rep_{r['key_hex']}",
                                     "score": r["score"], "text": r["text"]})

    out["candidates"].sort(key=lambda x: -x["score"])
    out["candidates"] = out["candidates"][:12]
    return out

# ============ OBJDUMP / FUNCTIONS ============
def get_disasm(so_path):
    for tool in ("llvm-objdump", "objdump"):
        rc, out, _ = run_cmd([tool, "-d", "--no-show-raw-insn", str(so_path)], timeout=120)
        if rc == 0 and out:
            return out
    return ""

def find_decrypt_functions(so_path):
    dis = get_disasm(so_path)
    hits, seen = [], set()
    cur = None
    for line in dis.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m: cur = m.group(1)
        if re.search(r"(?i)(decrypt|decode|unxor|aes|cipher|unmask|unpack|base64)", line) or \
           re.search(r"(?i)(decrypt|decode|unxor|aes)", cur or ""):
            if cur and cur not in seen:
                hits.append(cur); seen.add(cur)
    return hits[:50]

# ============ UNICORN ============
def emulate_decrypt(so_path, func_name, input_bytes):
    try:
        from unicorn import Uc, UC_ARCH_ARM64, UC_ARCH_ARM, UC_ARCH_X86, \
            UC_MODE_ARM, UC_MODE_64, UC_MODE_32, UC_HOOK_CODE, UcError
        from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_SP
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP
        from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RSP, UC_X86_REG_RAX
    except ImportError:
        return {"ok": False, "error": "pip install unicorn"}
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError:
        return {"ok": False, "error": "pip install pyelftools"}

    arch = get_arch(so_path)
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        base = 0x1000000
        segs = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segs.append((seg["p_vaddr"], seg["p_memsz"], seg.data()))
        symtab = elf.get_section_by_name(".symtab")
        func_addr = None
        if symtab:
            for sym in symtab.iter_symbols():
                if sym.name == func_name:
                    func_addr = sym["st_value"]; break
        if func_addr is None:
            return {"ok": False, "error": f"symbol '{func_name}' not found"}

        if arch == "arm64":
            mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            sp, a0, a1, ret = UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X0
        elif arch == "arm":
            mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
            sp, a0, a1, ret = UC_ARM_REG_SP, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R0
        elif arch == "x86_64":
            mu = Uc(UC_ARCH_X86, UC_MODE_64)
            sp, a0, a1, ret = UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX
        elif arch == "x86":
            mu = Uc(UC_ARCH_X86, UC_MODE_32)
            sp, a0, a1, ret = UC_X86_REG_RSP, UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RAX
        else:
            return {"ok": False, "error": f"arch: {arch}"}

        for vaddr, memsz, data in segs:
            page = (vaddr & ~0xFFF) + base
            size = ((vaddr + memsz + 0xFFF) & ~0xFFF) - (vaddr & ~0xFFF)
            try:
                mu.mem_map(page, size); mu.mem_write(vaddr + base, data)
            except UcError:
                pass

        STACK = 0x70000000
        mu.mem_map(STACK, 0x100000)
        mu.reg_write(sp, STACK + 0x100000 - 0x1000)

        IN, OUT = 0x60000000, 0x61000000
        mu.mem_map(IN, 0x10000); mu.mem_map(OUT, 0x10000)
        mu.mem_write(IN, input_bytes + b"\x00")
        mu.reg_write(a0, IN); mu.reg_write(a1, OUT)

        sentinel = 0x5FFFFFF0
        try: mu.mem_map(sentinel & ~0xFFF, 0x1000)
        except UcError: pass
        spv = mu.reg_read(sp)
        width = 8 if arch in ("arm64", "x86_64") else 4
        mu.mem_write(spv, sentinel.to_bytes(width, "little"))

        trace = []
        def hook(uc, addr, size, ud):
            trace.append(addr)
            if addr == sentinel or len(trace) > 300000:
                uc.emu_stop()
        mu.hook_add(UC_HOOK_CODE, hook)
        try:
            mu.emu_start(base + func_addr, sentinel, timeout=5_000_000, count=2_000_000)
        except UcError:
            pass

        def clean(b):
            z = b.find(b"\x00")
            return b[:z] if z != -1 else b

        out_b = clean(mu.mem_read(OUT, 0x1000))
        in_b = clean(mu.mem_read(IN, 0x1000))
        return {
            "ok": True, "arch": arch, "function": func_name,
            "func_addr": hex(func_addr), "retval": hex(mu.reg_read(ret)),
            "output": out_b.decode("utf-8", "replace"),
            "output_hex": out_b.hex()[:200],
            "input_after": in_b.decode("utf-8", "replace"),
            "trace_len": len(trace),
        }

# ============ FILE HELPERS ============
def find_file(name):
    name = safe_name(name)
    if not name: return None
    for d in (OUTPUTS, UPLOADS):
        f = d / name
        if f.exists() and f.is_file():
            return f
    return None

def is_patched(name):
    return (OUTPUTS / name).exists()

# ============ ROUTES ============
@app.route("/")
def index():
    return Response(HTML, mimetype="text/html; charset=utf-8")

def auth_ok():
    if not AUTH_TOKEN: return True
    tok = request.headers.get("X-Token") or request.args.get("token")
    return tok == AUTH_TOKEN

@app.route("/api/upload", methods=["POST"])
def api_upload():
    if not auth_ok(): return jsonify({"ok": False, "error": "unauthorized"}), 401
    if "file" not in request.files:
        return jsonify({"ok": False, "error": "no file"}), 400
    f = request.files["file"]
    name = safe_name(f.filename)
    if not name:
        return jsonify({"ok": False, "error": "bad name"}), 400
    dest = UPLOADS / name
    f.save(dest)
    # remove stale patched version if re-uploading
    patched = OUTPUTS / name
    if patched.exists(): patched.unlink()
    return jsonify({"ok": True, "name": name, "size": dest.stat().st_size})

@app.route("/api/files")
def api_files():
    if not auth_ok(): return jsonify({"ok": False}), 401
    files = []
    for p in sorted(UPLOADS.glob("*")):
        if p.is_file():
            files.append({"name": p.name, "size": p.stat().st_size,
                          "patched": is_patched(p.name)})
    return jsonify({"files": files})

@app.route("/api/rodata")
def api_rodata():
    if not auth_ok(): return jsonify({"ok": False}), 401
    name = request.args.get("name", "")
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    try:
        info = get_rodata_info(str(f))
        strings = extract_strings(info["data"], info["file_offset"])
        # limit for UI
        return jsonify({
            "ok": True, "name": name,
            "arch": get_arch(str(f)),
            "patched": is_patched(name),
            "section": {
                "name": info["section_name"],
                "file_offset": info["file_offset"],
                "size": info["size"],
                "vaddr": info["vaddr"],
                "strings_count": len(strings),
            },
            "strings": strings[:800],
            "truncated": len(strings) > 800,
        })
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400

@app.route("/api/crack")
def api_crack():
    if not auth_ok(): return jsonify({"ok": False}), 401
    name = request.args.get("name", "")
    offset = request.args.get("offset", type=int)
    f = find_file(name)
    if not f or offset is None:
        return jsonify({"ok": False, "error": "bad request"}), 400
    try:
        info = get_rodata_info(str(f))
        data = info["data"]
        # read null-terminated or up to non-printable
        end = offset
        while end < len(data) and 32 <= data[end] < 127:
            end += 1
        text = data[offset:end].decode("latin1")
        return jsonify({"ok": True, "offset": offset, "text": text,
                        "crack": auto_crack(text)})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400

@app.route("/api/functions")
def api_functions():
    if not auth_ok(): return jsonify({"ok": False}), 401
    name = request.args.get("name", "")
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    return jsonify({"ok": True, "functions": find_decrypt_functions(str(f))})

@app.route("/api/emulate", methods=["POST"])
def api_emulate():
    if not auth_ok(): return jsonify({"ok": False}), 401
    j = request.get_json(force=True, silent=True) or {}
    name = j.get("name", "")
    func = j.get("func", "")
    input_str = j.get("input", "")
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    if not func:
        return jsonify({"ok": False, "error": "no function"}), 400
    try:
        res = emulate_decrypt(str(f), func, input_str.encode("latin1", "ignore"))
        return jsonify(res)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/edit", methods=["POST"])
def api_edit():
    if not auth_ok(): return jsonify({"ok": False}), 401
    j = request.get_json(force=True, silent=True) or {}
    name = safe_name(j.get("name", ""))
    offset = j.get("offset")
    old_len = j.get("old_len")
    has_null = j.get("has_null", True)
    new_text = j.get("new_text", "")

    if not name or offset is None or old_len is None:
        return jsonify({"ok": False, "error": "bad args"}), 400

    # use current working copy (outputs if exists else uploads)
    src = find_file(name)
    if not src:
        return jsonify({"ok": False, "error": "not found"}), 404

    new_bytes = new_text.encode("latin1", "ignore")
    # check against max length
    max_len = j.get("max_length", old_len)
    if len(new_bytes) > max_len:
        return jsonify({"ok": False, "error":
                        f"too long: {len(new_bytes)} bytes (max {max_len})"}), 400

    out_path = OUTPUTS / name
    try:
        patch_string(str(src), int(offset), int(old_len), bool(has_null),
                     new_bytes, str(out_path))
        return jsonify({"ok": True, "patched_path": str(out_path),
                        "size": out_path.stat().st_size})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400

@app.route("/api/download")
def api_download():
    if not auth_ok(): return "unauthorized", 401
    name = safe_name(request.args.get("name", ""))
    f = find_file(name)
    if not f:
        return "not found", 404
    return send_file(str(f), as_attachment=True, download_name=f.name)

@app.route("/api/reset", methods=["POST"])
def api_reset():
    if not auth_ok(): return jsonify({"ok": False}), 401
    j = request.get_json(force=True, silent=True) or {}
    name = safe_name(j.get("name", ""))
    if not name: return jsonify({"ok": False}), 400
    p = OUTPUTS / name
    if p.exists(): p.unlink()
    return jsonify({"ok": True})

@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "version": "3.0"})

# ============ EMBEDDED PREMIUM MOBILE UI ============
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<meta name="theme-color" content="#070b24">
<title>SO Decryptor Pro</title>
<style>
:root{
  --bg1:#070b24; --bg2:#141b3d; --bg3:#1a1240;
  --card:rgba(255,255,255,.045);
  --card2:rgba(255,255,255,.075);
  --border:rgba(255,255,255,.09);
  --text:#e6ecff;
  --dim:#8a95b8;
  --cyan:#00d4ff;
  --purple:#a855f7;
  --green:#10b981;
  --orange:#f59e0b;
  --red:#ef4444;
  --radius:16px;
}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
html,body{height:100%}
body{
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',sans-serif;
  background:radial-gradient(circle at 20% 0%,var(--bg2) 0%,var(--bg1) 40%),
             radial-gradient(circle at 100% 100%,var(--bg3) 0%,transparent 50%);
  background-attachment:fixed;
  color:var(--text);
  min-height:100vh;
  padding:0 0 90px 0;
  -webkit-font-smoothing:antialiased;
  overflow-x:hidden;
}
/* header */
.hdr{
  position:sticky;top:0;z-index:50;
  padding:14px 16px 12px;
  background:linear-gradient(180deg,rgba(7,11,36,.95) 0%,rgba(7,11,36,.75) 70%,transparent 100%);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  display:flex;align-items:center;justify-content:space-between;
}
.hdr h1{
  font-size:17px;font-weight:700;letter-spacing:.3px;
  background:linear-gradient(135deg,var(--cyan),var(--purple));
  -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;
  display:flex;align-items:center;gap:6px;
}
.hdr .ver{
  font-size:10px;font-weight:600;padding:3px 8px;
  background:rgba(0,212,255,.15);color:var(--cyan);
  border:1px solid rgba(0,212,255,.3);border-radius:20px;
}
/* container */
.wrap{max-width:720px;margin:0 auto;padding:0 14px}
/* card */
.card{
  background:var(--card);
  border:1px solid var(--border);
  border-radius:var(--radius);
  padding:16px;
  margin-bottom:14px;
  backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
  box-shadow:0 4px 24px rgba(0,0,0,.3);
  animation:fadeUp .35s ease;
}
@keyframes fadeUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
.card h2{
  font-size:14px;font-weight:700;margin-bottom:12px;color:var(--cyan);
  display:flex;align-items:center;gap:8px;letter-spacing:.3px;
}
/* buttons */
button, .btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;
  background:linear-gradient(135deg,var(--cyan) 0%,var(--purple) 100%);
  color:#fff;border:0;
  padding:12px 18px;border-radius:10px;
  font-family:inherit;font-size:14px;font-weight:600;
  cursor:pointer;min-height:44px;
  transition:all .18s ease;
  box-shadow:0 2px 12px rgba(0,212,255,.25);
  flex-shrink:0;
}
button:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(0,212,255,.4)}
button:active{transform:translateY(0) scale(.98)}
button:disabled{opacity:.45;cursor:not-allowed;transform:none;box-shadow:none}
button.sec{background:var(--card2);box-shadow:none;border:1px solid var(--border)}
button.sec:hover{background:rgba(255,255,255,.12);box-shadow:none}
button.ok{background:linear-gradient(135deg,var(--green),#059669)}
button.warn{background:linear-gradient(135deg,var(--orange),#d97706)}
button.dngr{background:linear-gradient(135deg,var(--red),#b91c1c)}
button.sm{padding:8px 12px;font-size:12px;min-height:36px}
/* inputs */
input, textarea, select{
  width:100%;background:rgba(0,0,0,.35);
  border:1px solid var(--border);border-radius:10px;
  padding:12px;color:var(--text);
  font-family:inherit;font-size:14px;
  min-height:44px;outline:none;
  transition:border-color .15s;
}
input:focus,textarea:focus,select:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(0,212,255,.15)}
textarea{min-height:120px;font-family:ui-monospace,'Courier New',monospace;font-size:13px;resize:vertical}
.mono{font-family:ui-monospace,'Courier New',monospace}
/* file input */
.upload-zone{
  display:flex;flex-direction:column;gap:10px;align-items:stretch;
}
.upload-zone input[type=file]{padding:10px}
/* file rows */
.frow{
  display:flex;align-items:center;justify-content:space-between;gap:10px;
  padding:12px;border-radius:10px;
  background:var(--card2);border:1px solid var(--border);
  margin-bottom:8px;transition:all .15s;
}
.frow:active{transform:scale(.99)}
.frow .fname{font-weight:600;font-size:13px;word-break:break-all}
.frow .meta{font-size:11px;color:var(--dim);margin-top:2px}
.badge{display:inline-block;padding:2px 8px;border-radius:20px;font-size:10px;font-weight:700;letter-spacing:.3px;text-transform:uppercase}
.b-patch{background:rgba(16,185,129,.2);color:var(--green);border:1px solid rgba(16,185,129,.4)}
.b-orig{background:rgba(138,149,184,.15);color:var(--dim);border:1px solid rgba(138,149,184,.3)}
/* info grid */
.kv{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px}
.kv .item{background:rgba(0,0,0,.25);padding:10px;border-radius:8px;border:1px solid var(--border)}
.kv .k{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:2px}
.kv .v{font-size:13px;font-weight:600;color:var(--text);word-break:break-all}
/* string list */
.slist{display:flex;flex-direction:column;gap:6px}
.srow{
  background:rgba(0,0,0,.22);border:1px solid var(--border);
  border-radius:10px;padding:10px 12px;cursor:pointer;
  transition:all .15s;
}
.srow:active{transform:scale(.99);background:rgba(0,212,255,.08)}
.srow .she{display:flex;align-items:center;justify-content:space-between;gap:8px}
.srow .stext{
  font-family:ui-monospace,'Courier New',monospace;
  font-size:12px;color:var(--text);
  word-break:break-all;
  max-height:2.8em;overflow:hidden;
  line-height:1.4;
}
.srow .soff{font-size:10px;color:var(--dim);flex-shrink:0}
.srow .smeta{font-size:10px;color:var(--dim);margin-top:4px;display:flex;gap:8px;flex-wrap:wrap}
.srow.expanded .stext{max-height:none}
.srow.expanded{background:rgba(0,212,255,.06);border-color:rgba(0,212,255,.35)}
/* crack results */
.cracks{margin-top:10px;padding-top:10px;border-top:1px solid var(--border)}
.crack-item{
  background:rgba(0,0,0,.35);border-radius:8px;padding:8px 10px;
  margin-bottom:6px;border-left:3px solid var(--cyan);
}
.crack-item .method{font-size:10px;color:var(--cyan);font-weight:700;text-transform:uppercase;letter-spacing:.4px}
.crack-item .score{font-size:10px;color:var(--dim);float:right}
.crack-item .ctext{
  font-family:ui-monospace,'Courier New',monospace;
  font-size:12px;margin-top:4px;color:var(--green);
  word-break:break-all;
}
.crack-item .actions{margin-top:6px;display:flex;gap:6px;flex-wrap:wrap}
/* modal */
.modal{
  position:fixed;inset:0;background:rgba(0,0,0,.75);
  backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);
  z-index:200;display:flex;align-items:flex-end;justify-content:center;
  animation:fadeIn .2s;
}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
.modal.hidden{display:none}
.modal-content{
  background:linear-gradient(180deg,#151c42 0%,#0b1030 100%);
  border:1px solid var(--border);border-radius:20px 20px 0 0;
  width:100%;max-width:720px;max-height:88vh;
  display:flex;flex-direction:column;
  animation:slideUp .25s ease;
  box-shadow:0 -8px 40px rgba(0,0,0,.5);
}
@keyframes slideUp{from{transform:translateY(100%)}to{transform:translateY(0)}}
@media(min-width:700px){
  .modal{align-items:center}
  .modal-content{border-radius:20px;max-height:80vh}
}
.modal-header{
  display:flex;align-items:center;justify-content:space-between;
  padding:16px 18px;border-bottom:1px solid var(--border);
  flex-shrink:0;
}
.modal-header h3{font-size:15px;font-weight:700;color:var(--cyan)}
.modal-body{padding:18px;overflow-y:auto;flex:1;-webkit-overflow-scrolling:touch}
.modal-footer{
  padding:14px 18px;border-top:1px solid var(--border);
  display:flex;gap:10px;justify-content:flex-end;flex-shrink:0;
  background:rgba(0,0,0,.25);
}
.close{
  background:transparent;color:var(--dim);font-size:24px;
  width:36px;height:36px;padding:0;min-height:36px;box-shadow:none;
  border-radius:8px;
}
.close:hover{background:rgba(255,255,255,.1);color:var(--text);box-shadow:none}
/* toast */
.toast{
  position:fixed;bottom:100px;left:50%;transform:translateX(-50%);
  background:rgba(0,0,0,.9);border:1px solid var(--border);
  padding:12px 20px;border-radius:12px;font-size:13px;font-weight:600;
  z-index:300;box-shadow:0 4px 24px rgba(0,0,0,.5);
  animation:toastIn .25s ease;
  max-width:90vw;text-align:center;
}
@keyframes toastIn{from{opacity:0;transform:translate(-50%,20px)}to{opacity:1;transform:translate(-50%,0)}}
.toast.ok{border-color:var(--green);color:var(--green)}
.toast.err{border-color:var(--red);color:var(--red)}
.toast.hidden{display:none}
/* bottom nav */
.bnav{
  position:fixed;bottom:0;left:0;right:0;z-index:40;
  background:linear-gradient(180deg,rgba(7,11,36,.85) 0%,rgba(7,11,36,.98) 100%);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  border-top:1px solid var(--border);
  display:flex;justify-content:space-around;
  padding:8px 0 max(8px,env(safe-area-inset-bottom));
}
.bnav button{
  background:transparent;color:var(--dim);
  border-radius:10px;padding:6px 10px;min-height:56px;
  flex-direction:column;gap:2px;
  font-size:10px;font-weight:600;letter-spacing:.3px;
  box-shadow:none;flex:1;max-width:90px;
}
.bnav button.active{color:var(--cyan);box-shadow:none}
.bnav button .ico{font-size:18px;line-height:1}
/* misc */
.spinner{
  display:inline-block;width:14px;height:14px;
  border:2px solid rgba(255,255,255,.2);border-top-color:var(--cyan);
  border-radius:50%;animation:spin .7s linear infinite;
}
@keyframes spin{to{transform:rotate(360deg)}}
.hidden{display:none!important}
.center{text-align:center}
.mt{margin-top:12px}
.dim{color:var(--dim);font-size:12px}
.danger-note{color:var(--red);font-size:11px;margin-top:6px}
.warn-note{color:var(--orange);font-size:11px;margin-top:6px}
.empty{text-align:center;color:var(--dim);padding:24px;font-size:13px}
code{background:rgba(0,0,0,.35);padding:2px 6px;border-radius:4px;font-size:11px;font-family:ui-monospace,monospace}
.copy{
  background:var(--card2);color:var(--dim);
  padding:4px 8px;font-size:10px;min-height:24px;border-radius:6px;box-shadow:none;
}
.copy:hover{background:rgba(0,212,255,.2);color:var(--cyan);box-shadow:none}
</style>
</head>
<body>

<header class="hdr">
  <h1>🔥 SO Decryptor Pro</h1>
  <span class="ver">v3.0</span>
</header>

<div class="wrap">

  <!-- UPLOAD -->
  <div class="card">
    <h2>📤 Upload .so File</h2>
    <div class="upload-zone">
      <input type="file" id="fileInput" accept=".so">
      <button onclick="upload()">⬆ Upload</button>
    </div>
  </div>

  <!-- FILES -->
  <div class="card">
    <h2>📁 Files</h2>
    <div id="fileList" class="slist"></div>
  </div>

  <!-- RODATA -->
  <div class="card hidden" id="rodataCard">
    <h2>🎯 .rodata Section</h2>
    <div id="rodataInfo"></div>
    <div class="kv" id="rodataKv"></div>
    <div style="margin-bottom:10px;">
      <input type="text" id="searchInput" placeholder="🔎 filter strings..." oninput="filterStrings()">
    </div>
    <div id="stringList" class="slist"></div>
  </div>

  <!-- DECRYPT FUNCTIONS -->
  <div class="card hidden" id="funcCard">
    <h2>⚡ Decrypt Functions (Unicorn)</h2>
    <div id="funcList" class="slist"></div>
  </div>

  <!-- EMULATE -->
  <div class="card hidden" id="emuCard">
    <h2>🚀 Emulate Decrypt Function</h2>
    <div id="emuForm"></div>
  </div>

</div>

<!-- bottom nav -->
<nav class="bnav">
  <button onclick="scrollTo(0,0)" class="active"><span class="ico">📤</span>Upload</button>
  <button onclick="refreshFiles()"><span class="ico">📁</span>Files</button>
  <button onclick="showRodata()"><span class="ico">🎯</span>.rodata</button>
  <button onclick="showFuncs()"><span class="ico">⚡</span>Decrypt</button>
</nav>

<!-- modal -->
<div class="modal hidden" id="editModal">
  <div class="modal-content">
    <div class="modal-header">
      <h3 id="modalTitle">Edit String</h3>
      <button class="close" onclick="closeModal()">×</button>
    </div>
    <div class="modal-body" id="modalBody"></div>
    <div class="modal-footer">
      <button class="sec" onclick="closeModal()">Cancel</button>
      <button class="ok" onclick="saveEdit()">💾 Save & Patch</button>
    </div>
  </div>
</div>

<!-- toast -->
<div class="toast hidden" id="toast"></div>

<script>
let TOKEN = localStorage.getItem('sd_token') || '';
let currentFile = null;
let rodataData = null;
let currentEdit = null;

function authHeaders() {
  return TOKEN ? {'X-Token': TOKEN} : {};
}

function toast(msg, kind='ok') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast ' + kind;
  clearTimeout(t._tm);
  t._tm = setTimeout(() => t.className = 'toast hidden', 2800);
}

async function api(path, opts={}) {
  const r = await fetch(path, {headers: {...authHeaders(), ...(opts.headers||{})}, ...opts});
  const j = await r.json().catch(() => ({ok:false, error:'invalid response'}));
  return j;
}

// ============ UPLOAD ============
async function upload() {
  const f = document.getElementById('fileInput').files[0];
  if (!f) return toast('Pick a file first', 'err');
  const fd = new FormData();
  fd.append('file', f);
  toast('Uploading...', 'ok');
  const r = await fetch('/api/upload', {method:'POST', body: fd, headers: authHeaders()});
  const j = await r.json();
  if (j.ok) {
    toast('✅ Uploaded: ' + j.name);
    document.getElementById('fileInput').value = '';
    refreshFiles();
  } else {
    toast('❌ ' + j.error, 'err');
  }
}

// ============ FILES ============
async function refreshFiles() {
  const j = await api('/api/files');
  const div = document.getElementById('fileList');
  div.innerHTML = '';
  if (!j.files || j.files.length === 0) {
    div.innerHTML = '<div class="empty">No files yet. Upload a .so</div>';
    return;
  }
  j.files.forEach(f => {
    const row = document.createElement('div');
    row.className = 'frow';
    row.innerHTML = `
      <div style="min-width:0;flex:1;">
        <div class="fname">${escapeHtml(f.name)}</div>
        <div class="meta">
          ${f.size.toLocaleString()} bytes
          ${f.patched ? '<span class="badge b-patch">patched</span>'
                      : '<span class="badge b-orig">original</span>'}
        </div>
      </div>
      <div style="display:flex;gap:6px;flex-shrink:0;">
        <button class="sm ok" onclick="selectFile('${escapeAttr(f.name)}')">Open</button>
      </div>
    `;
    div.appendChild(row);
  });
}

function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function escapeAttr(s){return escapeHtml(s)}

// ============ SELECT FILE ============
async function selectFile(name) {
  currentFile = name;
  toast('Loading ' + name + '...');
  await showRodata();
}

async function showRodata() {
  if (!currentFile) return toast('Select a file first', 'err');
  const j = await api('/api/rodata?name=' + encodeURIComponent(currentFile));
  if (!j.ok) return toast('❌ ' + j.error, 'err');
  rodataData = j;

  document.getElementById('rodataCard').classList.remove('hidden');
  document.getElementById('rodataKv').innerHTML = `
    <div class="item"><div class="k">File</div><div class="v">${escapeHtml(j.name)}</div></div>
    <div class="item"><div class="k">Arch</div><div class="v">${j.arch}</div></div>
    <div class="item"><div class="k">Section</div><div class="v">${j.section.name}</div></div>
    <div class="item"><div class="k">Size</div><div class="v">${j.section.size.toLocaleString()} B</div></div>
    <div class="item"><div class="k">File offset</div><div class="v mono">0x${j.section.file_offset.toString(16)}</div></div>
    <div class="item"><div class="k">Vaddr</div><div class="v mono">0x${j.section.vaddr.toString(16)}</div></div>
    <div class="item"><div class="k">Strings</div><div class="v">${j.section.strings_count}</div></div>
    <div class="item"><div class="k">Status</div><div class="v">${j.patched ? '✅ Patched' : '📄 Original'}</div></div>
  `;

  renderStrings(j.strings);
  document.getElementById('rodataCard').scrollIntoView({behavior:'smooth', block:'start'});

  // also load decrypt functions
  loadFunctions();
}

function renderStrings(strings) {
  const div = document.getElementById('stringList');
  div.innerHTML = '';
  if (!strings || strings.length === 0) {
    div.innerHTML = '<div class="empty">No printable strings found in .rodata</div>';
    return;
  }
  strings.forEach((s, idx) => {
    const row = document.createElement('div');
    row.className = 'srow';
    row.dataset.idx = idx;
    row.dataset.text = s.text;
    row.innerHTML = `
      <div class="she">
        <div class="stext">${escapeHtml(s.text)}</div>
        <div class="soff">0x${s.section_offset.toString(16)}</div>
      </div>
      <div class="smeta">
        <span>len ${s.length}</span>
        <span>max ${s.max_length}</span>
        <span>@0x${s.file_offset.toString(16)}</span>
      </div>
    `;
    row.onclick = () => toggleString(row, s);
    div.appendChild(row);
  });
}

function filterStrings() {
  const q = document.getElementById('searchInput').value.toLowerCase();
  document.querySelectorAll('#stringList .srow').forEach(row => {
    const txt = (row.dataset.text || '').toLowerCase();
    row.style.display = (!q || txt.includes(q)) ? '' : 'none';
  });
}

async function toggleString(row, s) {
  if (row.classList.contains('expanded')) {
    row.classList.remove('expanded');
    const exp = row.querySelector('.cracks');
    if (exp) exp.remove();
    return;
  }
  row.classList.add('expanded');
  const cracksDiv = document.createElement('div');
  cracksDiv.className = 'cracks';
  cracksDiv.innerHTML = '<div class="dim"><span class="spinner"></span> Analyzing...</div>';
  row.appendChild(cracksDiv);

  const j = await api(`/api/crack?name=${encodeURIComponent(currentFile)}&offset=${s.section_offset}`);
  if (!j.ok) {
    cracksDiv.innerHTML = `<div class="dim">Error: ${j.error}</div>`;
    return;
  }
  const c = j.crack;
  let html = '';
  if (c.candidates.length === 0) {
    html += '<div class="dim">No easy auto-crack. Try Unicorn emulation.</div>';
  } else {
    c.candidates.forEach(cand => {
      html += `
        <div class="crack-item">
          <span class="method">${escapeHtml(cand.method)}</span>
          <span class="score">score ${cand.score}</span>
          <div class="ctext">${escapeHtml(cand.text)}</div>
          <div class="actions">
            <button class="copy" onclick="copyText('${escapeAttr(cand.text).replace(/'/g,"\\'")}')">📋 Copy</button>
            <button class="copy" onclick="useCracked('${escapeAttr(cand.text).replace(/'/g,"\\'")}')">→ Use as edit</button>
          </div>
        </div>
      `;
    });
  }
  html += `
    <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;">
      <button class="sm ok" onclick="openEdit(${s.section_offset}, ${s.length}, ${s.has_null})">✏️ Edit manually</button>
      <button class="sm sec" onclick="emulateWithInput(${s.section_offset})">⚡ Emulate decrypt</button>
    </div>
  `;
  cracksDiv.innerHTML = html;
}

function copyText(t) {
  navigator.clipboard?.writeText(t).then(()=>toast('📋 Copied')).catch(()=>toast('Copy failed','err'));
}

function useCracked(t) {
  // find the currently expanded string info
  const s = findStringByIndex(document.querySelector('.srow.expanded')?.dataset.idx);
  if (!s) return toast('Select a string first', 'err');
  openEdit(s.section_offset, s.length, s.has_null, t);
}

function findStringByIndex(idx) {
  if (!rodataData || idx === undefined) return null;
  return rodataData.strings[parseInt(idx)];
}

// ============ EDIT ============
function openEdit(offset, oldLen, hasNull, prefill='') {
  const s = rodataData.strings.find(x => x.section_offset === offset);
  if (!s) return toast('String not found', 'err');
  currentEdit = s;

  document.getElementById('modalTitle').textContent = 'Edit string @ 0x' + offset.toString(16);
  document.getElementById('modalBody').innerHTML = `
    <div class="kv">
      <div class="item"><div class="k">Original length</div><div class="v">${s.length} bytes</div></div>
      <div class="item"><div class="k">Max length</div><div class="v">${s.max_length} bytes</div></div>
    </div>
    <div class="dim" style="margin-bottom:8px;">
      Original: <code style="word-break:break-all">${escapeHtml(s.text.slice(0,200))}</code>
    </div>
    <div class="dim" style="margin-bottom:6px;">New text (max ${s.max_length} bytes):</div>
    <textarea id="editText" oninput="updateEditLen()">${escapeHtml(prefill || s.text)}</textarea>
    <div id="editLenInfo" class="dim mt"></div>
    <div class="warn-note">⚠ If new text is longer than original, it will extend into null padding (if available). Otherwise it will error.</div>
  `;
  document.getElementById('editModal').classList.remove('hidden');
  updateEditLen();
}

function updateEditLen() {
  if (!currentEdit) return;
  const v = document.getElementById('editText').value;
  const len = new TextEncoder().encode(v).length;
  const max = currentEdit.max_length;
  const info = document.getElementById('editLenInfo');
  let color = 'var(--green)', msg = `✅ ${len} / ${max} bytes`;
  if (len > max) { color = 'var(--red)'; msg = `❌ ${len} / ${max} bytes — TOO LONG`; }
  else if (len > currentEdit.length) { color = 'var(--orange)'; msg = `⚠ ${len} / ${max} bytes (extends into padding)`; }
  info.style.color = color;
  info.textContent = msg;
}

function closeModal() {
  document.getElementById('editModal').classList.add('hidden');
  currentEdit = null;
}

async function saveEdit() {
  if (!currentEdit) return;
  const newText = document.getElementById('editText').value;
  const body = {
    name: currentFile,
    offset: currentEdit.file_offset,
    old_len: currentEdit.length,
    max_length: currentEdit.max_length,
    has_null: currentEdit.has_null,
    new_text: newText,
  };
  const r = await fetch('/api/edit', {
    method:'POST',
    headers: {...authHeaders(), 'Content-Type':'application/json'},
    body: JSON.stringify(body),
  });
  const j = await r.json();
  if (!j.ok) return toast('❌ ' + j.error, 'err');

  toast('✅ Patched! Downloading...');
  closeModal();
  refreshFiles();
  // auto-download patched .so
  setTimeout(() => {
    window.location = '/api/download?name=' + encodeURIComponent(currentFile) +
                     (TOKEN ? '&token=' + encodeURIComponent(TOKEN) : '');
  }, 400);
}

// ============ FUNCTIONS / EMULATE ============
async function showFuncs() {
  if (!currentFile) return toast('Select a file first', 'err');
  await loadFunctions();
  document.getElementById('funcCard').scrollIntoView({behavior:'smooth'});
}

async function loadFunctions() {
  if (!currentFile) return;
  const j = await api('/api/functions?name=' + encodeURIComponent(currentFile));
  const div = document.getElementById('funcList');
  div.innerHTML = '';
  if (!j.ok || !j.functions || j.functions.length === 0) {
    div.innerHTML = '<div class="empty">No decrypt functions auto-detected. Try editing manually.</div>';
    document.getElementById('funcCard').classList.remove('hidden');
    return;
  }
  j.functions.forEach(fn => {
    const row = document.createElement('div');
    row.className = 'frow';
    row.innerHTML = `
      <div style="min-width:0;flex:1;">
        <div class="fname mono" style="font-size:12px;">${escapeHtml(fn)}</div>
      </div>
      <button class="sm ok" onclick="emulatePick('${escapeAttr(fn)}')">⚡ Run</button>
    `;
    div.appendChild(row);
  });
  document.getElementById('funcCard').classList.remove('hidden');
}

function emulatePick(funcName) {
  document.getElementById('emuCard').classList.remove('hidden');
  document.getElementById('emuForm').innerHTML = `
    <div class="kv">
      <div class="item"><div class="k">Function</div><div class="v mono" style="font-size:11px;">${escapeHtml(funcName)}</div></div>
    </div>
    <div class="dim" style="margin-bottom:6px;">Input string (encrypted) — copy from .rodata string above, or paste:</div>
    <textarea id="emuInput" placeholder="paste encrypted string here"></textarea>
    <button class="ok mt" onclick="runEmulate('${escapeAttr(funcName)}')">🚀 Emulate</button>
    <div id="emuResult" class="mt"></div>
  `;
  document.getElementById('emuCard').scrollIntoView({behavior:'smooth'});
}

function emulateWithInput(offset) {
  const s = rodataData.strings.find(x => x.section_offset === offset);
  if (!s) return;
  // auto-select first decrypt function if any
  api('/api/functions?name=' + encodeURIComponent(currentFile)).then(j => {
    if (!j.ok || !j.functions || j.functions.length === 0) {
      return toast('No decrypt functions found', 'err');
    }
    emulatePick(j.functions[0]);
    setTimeout(() => {
      const inp = document.getElementById('emuInput');
      if (inp) inp.value = s.text;
    }, 100);
  });
}

async function runEmulate(funcName) {
  const input = document.getElementById('emuInput').value;
  const res = document.getElementById('emuResult');
  res.innerHTML = '<div class="dim"><span class="spinner"></span> Emulating...</div>';
  const r = await fetch('/api/emulate', {
    method:'POST',
    headers:{...authHeaders(), 'Content-Type':'application/json'},
    body: JSON.stringify({name: currentFile, func: funcName, input: input}),
  });
  const j = await r.json();
  if (!j.ok) {
    res.innerHTML = `<div class="danger-note">❌ ${escapeHtml(j.error)}</div>`;
    return;
  }
  res.innerHTML = `
    <div class="kv">
      <div class="item"><div class="k">Arch</div><div class="v">${j.arch}</div></div>
      <div class="item"><div class="k">Return</div><div class="v mono">${j.retval}</div></div>
    </div>
    <div class="dim" style="margin-bottom:4px;">Output (retval):</div>
    <div class="crack-item" style="border-left-color:var(--green)">
      <div class="ctext">${escapeHtml(j.output || '(empty)')}</div>
      <div class="actions">
        <button class="copy" onclick="copyText('${escapeAttr(j.output||'').replace(/'/g,"\\'")}')">📋 Copy</button>
      </div>
    </div>
    <div class="dim" style="margin-top:8px;">Input after (in-place):</div>
    <div class="crack-item" style="border-left-color:var(--cyan)">
      <div class="ctext">${escapeHtml(j.input_after || '(empty)')}</div>
    </div>
    <div class="dim" style="margin-top:6px;">Trace length: ${j.trace_len}</div>
  `;
}

// ============ INIT ============
refreshFiles();
</script>
</body>
</html>
"""

# ============ ENTRY ============
if __name__ == "__main__":
    print(f"🔥 SO Decryptor Pro v3")
    print(f"   → http://{HOST}:{PORT}")
    print(f"   → workspace: {WORK}")
    print(f"   → auth: {'ENABLED' if AUTH_TOKEN else 'disabled'}")
    app.run(host=HOST, port=PORT, threaded=True, debug=False)
