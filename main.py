#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SO Decryptor Pro v4 — Stripped Binary URL Hunter
Auto-detects decrypt routine via xref analysis (no symbols needed),
runs via Unicorn, extracts URLs, supports XOR re-encrypt + patch.
"""

import os, sys, re, json, base64, math, subprocess, tempfile
from pathlib import Path

from flask import Flask, request, jsonify, send_file, Response
from flask_cors import CORS

# ================= CONFIG =================
HOST = os.environ.get("SD_HOST", "0.0.0.0")
PORT = int(os.environ.get("SD_PORT", "8080"))
AUTH_TOKEN = os.environ.get("SD_TOKEN", "")
MAX_MB = int(os.environ.get("SD_MAX_MB", "128"))
WORK = Path(os.environ.get("SD_WORK", str(Path.home() / "so_decryptor_v4")))
UPLOADS = WORK / "uploads"
OUTPUTS = WORK / "outputs"
for d in (UPLOADS, OUTPUTS):
    d.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
CORS(app)

# In-memory cache of found URLs per file
URL_CACHE = {}

URL_RE = re.compile(r'https?://[^\s"\'<>\\]+')

# ================= UTILS =================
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

def auth_ok():
    if not AUTH_TOKEN: return True
    tok = request.headers.get("X-Token") or request.args.get("token")
    return tok == AUTH_TOKEN

def find_file(name):
    name = safe_name(name)
    if not name: return None
    for d in (OUTPUTS, UPLOADS):
        f = d / name
        if f.exists() and f.is_file(): return f
    return None

# ================= ELF / RODATA =================
def get_rodata_info(so_path):
    from elftools.elf.elffile import ELFFile
    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        sec = None
        for cand in [".rodata", ".rodata.str1.1", ".rodata.str1.4", ".rodata.str1.8"]:
            s = elf.get_section_by_name(cand)
            if s: sec = s; break
        if not sec:
            for s in elf.iter_sections():
                if s.name.startswith(".rodata"):
                    sec = s; break
        if not sec:
            raise ValueError("no .rodata section")
        return {
            "name": sec.name,
            "vaddr": sec["sh_addr"],
            "size": sec["sh_size"],
            "file_offset": sec["sh_offset"],
            "data": sec.data(),
        }

def vaddr_to_section_offset(rodata, vaddr):
    """Convert absolute vaddr to section-relative offset."""
    off = vaddr - rodata["vaddr"]
    if 0 <= off < rodata["size"]:
        return off
    return None

def read_rodata_at(rodata, vaddr, max_len=2048):
    """Read bytes from .rodata at given vaddr, up to null or max_len."""
    off = vaddr_to_section_offset(rodata, vaddr)
    if off is None:
        return None
    data = rodata["data"][off:off + max_len]
    z = data.find(b"\x00")
    return data[:z] if z != -1 else data

def read_cstr_at(rodata, vaddr, max_len=4096):
    """Read null-terminated string starting at vaddr (may include non-printable)."""
    off = vaddr_to_section_offset(rodata, vaddr)
    if off is None:
        return None
    data = rodata["data"][off:off + max_len]
    z = data.find(b"\x00")
    return data[:z] if z != -1 else data

# ================= DISASM =================
def get_disasm(so_path, arch):
    """Return disasm text with address-resolved forms."""
    if arch in ("arm64", "arm"):
        # llvm-objdump shows adrp+add well
        rc, out, _ = run_cmd(["llvm-objdump", "-d", "--no-show-raw-insn", str(so_path)], timeout=120)
        if rc == 0 and out:
            return out
        rc, out, _ = run_cmd(["objdump", "-d", str(so_path)], timeout=120)
        return out if rc == 0 else ""
    else:
        # GNU objdump for x86_64 shows `# resolved` comments
        rc, out, _ = run_cmd(["objdump", "-d", "-M", "intel", str(so_path)], timeout=120)
        if rc == 0 and out:
            return out
        rc, out, _ = run_cmd(["llvm-objdump", "-d", "--no-show-raw-insn", str(so_path)], timeout=120)
        return out if rc == 0 else ""

def find_rodata_xrefs(disasm, arch, rodata):
    """
    Find code locations that load a .rodata address into a register,
    then find the next `bl`/`call` after them.

    Returns list of:
      {rodata_addr, func_addr, insn_addr, reg, raw_line}
    """
    refs = []
    rodata_lo = rodata["vaddr"]
    rodata_hi = rodata["vaddr"] + rodata["size"]
    lines = disasm.splitlines()

    if arch in ("arm64", "arm"):
        adrp_regs = {}  # reg -> page address
        cur_insn_addr = None
        for i, line in enumerate(lines):
            m_addr = re.match(r'^\s*([0-9a-f]+):', line)
            if not m_addr:
                continue
            cur_insn_addr = int(m_addr.group(1), 16)

            # adrp reg, 0xNNN or adrp reg, #0xNNN
            m_adrp = re.search(r'adrp\s+(x\d+),\s*#?0x([0-9a-f]+)', line)
            if m_adrp:
                adrp_regs[m_adrp.group(1)] = int(m_adrp.group(2), 16)
                continue

            # add reg, reg, #0xNNN
            m_add = re.search(r'\badd\s+(x\d+),\s+(x\d+),\s*#?0x([0-9a-f]+)', line)
            if m_add:
                dst, src, offset = m_add.group(1), m_add.group(2), int(m_add.group(3), 16)
                if src in adrp_regs:
                    target = adrp_regs[src] + offset
                    if rodata_lo <= target < rodata_hi:
                        # Find next bl within next 15 insns
                        func_addr = _find_next_bl(lines, i, 15)
                        refs.append({
                            "rodata_addr": target,
                            "func_addr": func_addr,
                            "insn_addr": cur_insn_addr,
                            "reg": dst,
                            "raw_line": line.strip(),
                        })
                    adrp_regs.pop(src, None)
                continue

            # Clear state on other reg writes (simplified)
            m_mov = re.search(r'\b(mov|ldr|ldp|str|stp|bl|b|cbz|cbnz|ret)\b', line)
            if m_mov:
                op = m_mov.group(1)
                if op in ("bl", "b", "cbz", "cbnz", "ret"):
                    adrp_regs.clear()
                elif op in ("mov", "ldr"):
                    # could be writing a tracked reg, be conservative
                    pass
                continue

    elif arch in ("x86_64", "x86"):
        for i, line in enumerate(lines):
            # lea reg, [rip + 0xNNN]  # resolved_addr
            m = re.search(r'lea\s+(\w+),\s*\[rip\s*[+-]\s*0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)', line)
            if m:
                target = int(m.group(2), 16)
                if rodata_lo <= target < rodata_hi:
                    func_addr = _find_next_call(lines, i, 15)
                    m_addr = re.match(r'^\s*([0-9a-f]+):', line)
                    refs.append({
                        "rodata_addr": target,
                        "func_addr": func_addr,
                        "insn_addr": int(m_addr.group(1), 16) if m_addr else 0,
                        "reg": m.group(1),
                        "raw_line": line.strip(),
                    })
            # Also direct: lea reg, [0xNNN]  # resolved
            m2 = re.search(r'lea\s+(\w+),\s*\[0x[0-9a-f]+\]\s*#\s*([0-9a-f]+)', line)
            if m2:
                target = int(m2.group(2), 16)
                if rodata_lo <= target < rodata_hi:
                    func_addr = _find_next_call(lines, i, 15)
                    m_addr = re.match(r'^\s*([0-9a-f]+):', line)
                    refs.append({
                        "rodata_addr": target,
                        "func_addr": func_addr,
                        "insn_addr": int(m_addr.group(1), 16) if m_addr else 0,
                        "reg": m2.group(1),
                        "raw_line": line.strip(),
                    })

    return refs

def _find_next_bl(lines, start_idx, max_lookahead=15):
    """Find next `bl 0xNNN` after start_idx."""
    for j in range(start_idx + 1, min(start_idx + max_lookahead, len(lines))):
        m = re.search(r'\bbl\s+0x([0-9a-f]+)', lines[j])
        if m:
            return int(m.group(1), 16)
    return None

def _find_next_call(lines, start_idx, max_lookahead=15):
    """Find next `call 0xNNN` or `call ...<addr>` after start_idx."""
    for j in range(start_idx + 1, min(start_idx + max_lookahead, len(lines))):
        m = re.search(r'\bcall\s+([0-9a-f]+)', lines[j])
        if m:
            return int(m.group(1), 16)
        m = re.search(r'\bcall\s+\S*\s*<[^>]*\+0x([0-9a-f]+)>', lines[j])
        if m:
            # could be plt call — skip
            continue
    return None

# ================= UNICORN EMULATION =================
def _uc_setup(arch):
    """Return (Uc arch/mode, regs list, sp reg, ret reg, ptr_width, hook consts)."""
    from unicorn import UC_HOOK_CODE
    if arch == "arm64":
        from unicorn import UC_ARCH_ARM64, UC_MODE_ARM
        from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1,
            UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_SP)
        return (UC_ARCH_ARM64, UC_MODE_ARM,
                [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3],
                UC_ARM64_REG_SP, UC_ARM64_REG_X0, 8, UC_HOOK_CODE)
    if arch == "arm":
        from unicorn import UC_ARCH_ARM, UC_MODE_ARM
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1,
            UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP)
        return (UC_ARCH_ARM, UC_MODE_ARM,
                [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3],
                UC_ARM_REG_SP, UC_ARM_REG_R0, 4, UC_HOOK_CODE)
    if arch == "x86_64":
        from unicorn import UC_ARCH_X86, UC_MODE_64
        from unicorn.x86_const import (UC_X86_REG_RDI, UC_X86_REG_RSI,
            UC_X86_REG_RDX, UC_X86_REG_RCX, UC_X86_REG_RSP, UC_X86_REG_RAX)
        return (UC_ARCH_X86, UC_MODE_64,
                [UC_X86_REG_RDI, UC_X86_REG_RSI, UC_X86_REG_RDX, UC_X86_REG_RCX],
                UC_X86_REG_RSP, UC_X86_REG_RAX, 8, UC_HOOK_CODE)
    if arch == "x86":
        from unicorn import UC_ARCH_X86, UC_MODE_32
        from unicorn.x86_const import (UC_X86_REG_EDI, UC_X86_REG_ESI,
            UC_X86_REG_EDX, UC_X86_REG_ECX, UC_X86_REG_ESP, UC_X86_REG_EAX)
        return (UC_ARCH_X86, UC_MODE_32,
                [UC_X86_REG_EDI, UC_X86_REG_ESI, UC_X86_REG_EDX, UC_X86_REG_ECX],
                UC_X86_REG_ESP, UC_X86_REG_EAX, 4, UC_HOOK_CODE)
    raise ValueError(f"unsupported arch: {arch}")

def emulate_function_multi(so_path, func_addr, rodata, x0_vaddr, patterns=None):
    """
    Emulate function at func_addr with x0 = x0_vaddr, try multiple arg patterns.
    Returns list of results with all outputs.
    """
    try:
        from unicorn import Uc, UcError
        from unicorn import UC_HOOK_CODE, UC_ARCH_ARM64, UC_ARCH_ARM, UC_ARCH_X86, \
            UC_MODE_ARM, UC_MODE_64, UC_MODE_32
        from elftools.elf.elffile import ELFFile
    except ImportError as e:
        return [{"ok": False, "error": f"missing: {e}"}]

    arch = get_arch(so_path)
    try:
        uc_arch, uc_mode, regs_x, sp_reg, ret_reg, ptr_w, hook_const = _uc_setup(arch)
    except Exception as e:
        return [{"ok": False, "error": str(e)}]

    with open(so_path, "rb") as f:
        elf = ELFFile(f)
        segments = []
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                segments.append((seg["p_vaddr"], seg["p_memsz"], seg.data()))

    base = 0x1000000
    sentinel = 0x5FFFFFF0
    IN_BUF = 0x60000000
    OUT_BUF = 0x61000000
    STACK = 0x70000000

    if patterns is None:
        patterns = [
            ("ptr_only",    [x0_vaddr, 0, 0, 0]),
            ("ptr_null",    [x0_vaddr, 0, 0, 0]),
            ("ptr_out",     [x0_vaddr, OUT_BUF, 0, 0]),
            ("ptr_len_out", [x0_vaddr, 0x100, OUT_BUF, 0]),
            ("ptr_out_len", [x0_vaddr, OUT_BUF, 0x100, 0]),
        ]

    results = []
    for pname, arg_vals in patterns:
        try:
            mu = Uc(uc_arch, uc_mode)
            for vaddr, memsz, data in segments:
                page = (vaddr & ~0xFFF) + base
                size = ((vaddr + memsz + 0xFFF) & ~0xFFF) - (vaddr & ~0xFFF)
                try:
                    mu.mem_map(page, size)
                    mu.mem_write(vaddr + base, data)
                except UcError:
                    pass

            mu.mem_map(STACK, 0x100000)
            mu.reg_write(sp_reg, STACK + 0x100000 - 0x1000)
            mu.mem_map(IN_BUF, 0x10000)
            mu.mem_map(OUT_BUF, 0x10000)

            # Set args (x0_vaddr is in original vaddr space)
            for i, v in enumerate(arg_vals):
                if i >= len(regs_x): break
                if v == x0_vaddr:
                    mu.reg_write(regs_x[i], x0_vaddr + base)
                else:
                    mu.reg_write(regs_x[i], v)

            # Return sentinel
            mu.mem_map(sentinel & ~0xFFF, 0x1000)
            spv = mu.reg_read(sp_reg)
            mu.mem_write(spv, sentinel.to_bytes(ptr_w, "little"))

            trace = []
            def hook(uc, addr, size, ud):
                trace.append(addr)
                if addr == sentinel or len(trace) > 400000:
                    uc.emu_stop()
            mu.hook_add(hook_const, hook)

            try:
                mu.emu_start(func_addr + base, sentinel,
                             timeout=4_000_000, count=1_500_000)
            except UcError:
                pass

            def clean(b, n=2048):
                if not b: return b""
                z = b.find(b"\x00")
                return b[:z][:n] if z != -1 else b[:n]

            # Capture outputs
            out_ret = b""
            retv = mu.reg_read(ret_reg)
            if retv and retv != sentinel and retv > 0x10000:
                try:
                    out_ret = clean(bytes(mu.mem_read(retv, 2048)))
                except Exception:
                    pass

            try:
                out_ob = clean(bytes(mu.mem_read(OUT_BUF, 2048)))
            except Exception:
                out_ob = b""

            # Check x0_vaddr memory (in-place modification)
            try:
                out_x0 = clean(bytes(mu.mem_read(x0_vaddr + base, 2048)))
            except Exception:
                out_x0 = b""

            original = read_rodata_at(rodata, x0_vaddr) or b""

            results.append({
                "ok": True,
                "pattern": pname,
                "retval": hex(retv),
                "output_ret": out_ret.decode("utf-8", "replace"),
                "output_out_buf": out_ob.decode("utf-8", "replace"),
                "output_x0": out_x0.decode("utf-8", "replace"),
                "output_ret_raw": out_ret,
                "output_out_buf_raw": out_ob,
                "output_x0_raw": out_x0,
                "original_cipher": original,
                "trace_len": len(trace),
            })
        except Exception as e:
            results.append({"ok": False, "pattern": pname, "error": str(e)})
    return results

def _extract_url_from_result(res):
    """Return (url, plaintext) if a URL found, else (None, None)."""
    for key in ("output_ret", "output_out_buf", "output_x0"):
        s = res.get(key, "")
        if not s: continue
        m = URL_RE.search(s)
        if m:
            return m.group(0), s
    return None, None

# ================= TRANSFORM DETECT + RE-ENCRYPT =================
def detect_transform(cipher: bytes, plain: bytes):
    """Detect XOR transform between cipher and plain."""
    n = min(len(cipher), len(plain))
    if n < 2:
        return {"type": "unknown"}
    if len(cipher) == len(plain):
        # Single-byte XOR
        key_bytes = set(cipher[i] ^ plain[i] for i in range(n))
        if len(key_bytes) == 1:
            return {"type": "xor_single", "key": bytes([next(iter(key_bytes))])}
        # Repeating XOR
        for period in range(2, min(33, n // 2 + 1)):
            key = bytes(cipher[i] ^ plain[i] for i in range(period))
            ok = all(cipher[i] ^ plain[i] == key[i % period] for i in range(n))
            if ok:
                return {"type": "xor_repeat", "key": key, "period": period}
        return {"type": "unknown_1to1"}
    if len(cipher) > len(plain):
        if len(cipher) == ((len(plain) + 2) // 3) * 4:
            return {"type": "base64"}
        if len(cipher) % 16 == 0 and (len(cipher) - len(plain)) in range(1, 17):
            return {"type": "aes_pkcs7"}
    return {"type": "unknown"}

def reencrypt_xor(new_plain: bytes, key: bytes):
    return bytes(new_plain[i] ^ key[i % len(key)] for i in range(len(new_plain)))

# ================= AUTO FIND URLS =================
def auto_find_urls(so_path):
    """Full pipeline: emulation-based + XOR fallback."""
    name = os.path.basename(so_path)
    arch = get_arch(so_path)
    rodata = get_rodata_info(so_path)
    disasm = get_disasm(so_path, arch)
    xrefs = find_rodata_xrefs(disasm, arch, rodata)

    results = []
    seen = set()

    # ---- Phase 1: Emulation-based ----
    for xref in xrefs:
        addr = xref["rodata_addr"]
        func_addr = xref["func_addr"]
        if addr in seen or func_addr is None:
            continue

        cipher = read_cstr_at(rodata, addr)
        if not cipher or len(cipher) < 4:
            continue

        emu_results = emulate_function_multi(so_path, func_addr, rodata, addr)
        for er in emu_results:
            if not er.get("ok"):
                continue
            url, plaintext = _extract_url_from_result(er)
            if not url:
                continue
            seen.add(addr)

            # Get the exact plaintext bytes that match the URL
            # (we need plain matching cipher length for XOR)
            # Reconstruct: take the raw output that contained the URL
            plain_raw = er.get("output_ret_raw") or \
                        er.get("output_out_buf_raw") or \
                        er.get("output_x0_raw") or b""
            # Also try to get plaintext from the full x0 memory (may differ)
            plain_full = read_cstr_at(rodata, addr)  # post-emulation, this may not reflect
            # Actually get from emulation: use output_x0_raw (after emulation)
            plain_after = er.get("output_x0_raw", b"")
            if not plain_after or plain_after == cipher:
                plain_after = plain_raw

            transform = detect_transform(cipher, plain_after)
            results.append({
                "source": "emulation",
                "rodata_vaddr": addr,
                "func_addr": func_addr,
                "insn_addr": xref["insn_addr"],
                "pattern": er["pattern"],
                "url": url,
                "plaintext": plaintext[:500],
                "ciphertext_hex": cipher.hex(),
                "plaintext_hex": plain_after.hex(),
                "transform": transform,
                "file_offset": rodata["file_offset"] + (addr - rodata["vaddr"]),
                "cipher_len": len(cipher),
                "plain_len": len(plain_after),
                "max_length": _max_length_at(rodata, addr),
            })
            break  # one URL per xref

    # ---- Phase 2: XOR brute-force fallback on remaining .rodata strings ----
    n = len(rodata["data"])
    i = 0
    while i < n:
        if 32 <= rodata["data"][i] < 127:
            start = i
            while i < n and 32 <= rodata["data"][i] < 127:
                i += 1
            text = rodata["data"][start:i].decode("latin1")
            addr = rodata["vaddr"] + start
            if addr in seen or "http://" in text or "https://" in text or len(text) < 8:
                continue
            cipher = rodata["data"][start:i]
            for k in range(1, 256):
                dec = bytes(b ^ k for b in cipher)
                dec_text = dec.decode("latin1", "ignore")
                m = URL_RE.search(dec_text)
                if m:
                    seen.add(addr)
                    results.append({
                        "source": "xor_bruteforce",
                        "rodata_vaddr": addr,
                        "func_addr": None,
                        "insn_addr": None,
                        "pattern": "xor_single",
                        "url": m.group(0),
                        "plaintext": dec_text,
                        "ciphertext_hex": cipher.hex(),
                        "plaintext_hex": dec.hex(),
                        "transform": {"type": "xor_single", "key": bytes([k])},
                        "file_offset": rodata["file_offset"] + start,
                        "cipher_len": len(cipher),
                        "plain_len": len(dec),
                        "max_length": _max_length_at(rodata, addr),
                    })
                    break
        else:
            i += 1

    # Cache for later replacement
    URL_CACHE[name] = {
        "so_path": str(so_path),
        "rodata_file_offset": rodata["file_offset"],
        "rodata_vaddr": rodata["vaddr"],
        "rodata_size": rodata["size"],
        "urls": results,
    }
    return results

def _max_length_at(rodata, vaddr):
    """Return max writeable length at vaddr (string_len + null_padding - 1)."""
    off = vaddr_to_section_offset(rodata, vaddr)
    if off is None: return 0
    data = rodata["data"]
    n = len(data)
    end = off
    while end < n and data[end] != 0:
        end += 1
    str_len = end - off
    pad = 0
    while end + pad < n and data[end + pad] == 0:
        pad += 1
    return str_len + max(0, pad - 1)

# ================= PATCH =================
def patch_so_with_url(so_path, url_info, new_url):
    """
    Re-encrypt new_url with detected transform, patch .so, save to outputs.
    Returns (ok, message, out_path)
    """
    transform = url_info.get("transform", {})
    old_cipher = bytes.fromhex(url_info["ciphertext_hex"])
    max_len = url_info["max_length"]
    file_offset = url_info["file_offset"]

    ttype = transform.get("type")

    if ttype == "xor_single":
        key = transform["key"]
        new_plain = new_url.encode("latin1", "ignore")
        if len(new_plain) > max_len:
            return False, f"new URL too long ({len(new_plain)} > {max_len})", None
        new_cipher = reencrypt_xor(new_plain, key)
        # pad to original cipher length
        if len(new_cipher) < len(old_cipher):
            new_cipher = new_cipher + b"\x00" * (len(old_cipher) - len(new_cipher))

    elif ttype == "xor_repeat":
        key = transform["key"]
        new_plain = new_url.encode("latin1", "ignore")
        if len(new_plain) > max_len:
            return False, f"new URL too long ({len(new_plain)} > {max_len})", None
        new_cipher = reencrypt_xor(new_plain, key)
        if len(new_cipher) < len(old_cipher):
            new_cipher = new_cipher + b"\x00" * (len(old_cipher) - len(new_cipher))

    elif ttype == "base64":
        # cipher = base64(plain)
        new_plain = new_url.encode("latin1", "ignore")
        new_cipher = base64.b64encode(new_plain)
        if len(new_cipher) > max_len:
            return False, f"base64-encoded URL too long ({len(new_cipher)} > {max_len})", None
        if len(new_cipher) < len(old_cipher):
            new_cipher = new_cipher + b"\x00" * (len(old_cipher) - len(new_cipher))

    else:
        return False, f"unsupported transform: {ttype} (manual patch needed)", None

    # Apply patch
    data = bytearray(Path(so_path).read_bytes())
    if file_offset + len(new_cipher) > len(data):
        return False, "patch exceeds file size", None
    data[file_offset:file_offset + len(new_cipher)] = new_cipher

    name = os.path.basename(so_path)
    out_path = OUTPUTS / name
    out_path.write_bytes(data)
    return True, "patched", str(out_path)

# ================= ROUTES =================
@app.route("/")
def index():
    return Response(HTML, mimetype="text/html; charset=utf-8")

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
    patched = OUTPUTS / name
    if patched.exists(): patched.unlink()
    URL_CACHE.pop(name, None)
    return jsonify({"ok": True, "name": name, "size": dest.stat().st_size})

@app.route("/api/files")
def api_files():
    if not auth_ok(): return jsonify({"ok": False}), 401
    files = []
    for p in sorted(UPLOADS.glob("*")):
        if p.is_file():
            files.append({
                "name": p.name,
                "size": p.stat().st_size,
                "patched": (OUTPUTS / p.name).exists(),
            })
    return jsonify({"files": files})

@app.route("/api/find_urls")
def api_find_urls():
    if not auth_ok(): return jsonify({"ok": False}), 401
    name = safe_name(request.args.get("name", ""))
    f = find_file(name)
    if not f:
        return jsonify({"ok": False, "error": "not found"}), 404
    try:
        urls = auto_find_urls(str(f))
        return jsonify({"ok": True, "name": name, "urls": urls,
                        "count": len(urls)})
    except Exception as e:
        import traceback
        return jsonify({"ok": False, "error": str(e),
                        "trace": traceback.format_exc()[-2000:]}), 500

@app.route("/api/replace_url", methods=["POST"])
def api_replace_url():
    if not auth_ok(): return jsonify({"ok": False}), 401
    j = request.get_json(force=True, silent=True) or {}
    name = safe_name(j.get("name", ""))
    rodata_vaddr = j.get("rodata_vaddr")
    new_url = j.get("new_url", "").strip()

    if not name or rodata_vaddr is None or not new_url:
        return jsonify({"ok": False, "error": "missing params"}), 400
    if not new_url.startswith(("http://", "https://")):
        return jsonify({"ok": False, "error": "URL must start with http:// or https://"}), 400

    cache = URL_CACHE.get(name)
    if not cache:
        # re-run analysis
        f = find_file(name)
        if not f:
            return jsonify({"ok": False, "error": "file not found"}), 404
        try:
            auto_find_urls(str(f))
            cache = URL_CACHE.get(name)
        except Exception as e:
            return jsonify({"ok": False, "error": f"analysis failed: {e}"}), 500

    url_info = None
    for u in cache.get("urls", []):
        if u["rodata_vaddr"] == rodata_vaddr:
            url_info = u
            break

    if not url_info:
        return jsonify({"ok": False, "error": "URL entry not found; re-run find_urls"}), 404

    f = find_file(name)
    ok, msg, out_path = patch_so_with_url(str(f), url_info, new_url)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400

    return jsonify({"ok": True, "patched": os.path.basename(out_path),
                    "message": f"Replaced '{url_info['url']}' with '{new_url}'"})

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
    URL_CACHE.pop(name, None)
    return jsonify({"ok": True})

@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "version": "4.0"})

# ================= HTML UI =================
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<meta name="theme-color" content="#070b24">
<title>SO Decryptor Pro</title>
<style>
:root{--bg1:#070b24;--bg2:#141b3d;--bg3:#1a1240;--card:rgba(255,255,255,.045);
--card2:rgba(255,255,255,.075);--border:rgba(255,255,255,.09);--text:#e6ecff;
--dim:#8a95b8;--cyan:#00d4ff;--purple:#a855f7;--green:#10b981;--orange:#f59e0b;--red:#ef4444;--radius:16px}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
background:radial-gradient(circle at 20% 0%,var(--bg2) 0%,var(--bg1) 40%),
radial-gradient(circle at 100% 100%,var(--bg3) 0%,transparent 50%);
background-attachment:fixed;color:var(--text);min-height:100vh;padding:0 0 90px 0;
overflow-x:hidden;-webkit-font-smoothing:antialiased}
.hdr{position:sticky;top:0;z-index:50;padding:14px 16px 12px;
background:linear-gradient(180deg,rgba(7,11,36,.95) 0%,rgba(7,11,36,.75) 70%,transparent 100%);
backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
display:flex;align-items:center;justify-content:space-between}
.hdr h1{font-size:17px;font-weight:700;background:linear-gradient(135deg,var(--cyan),var(--purple));
-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;display:flex;align-items:center;gap:6px}
.hdr .ver{font-size:10px;font-weight:600;padding:3px 8px;background:rgba(0,212,255,.15);
color:var(--cyan);border:1px solid rgba(0,212,255,.3);border-radius:20px}
.wrap{max-width:720px;margin:0 auto;padding:0 14px}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
padding:16px;margin-bottom:14px;backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
box-shadow:0 4px 24px rgba(0,0,0,.3);animation:fadeUp .35s ease}
@keyframes fadeUp{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:translateY(0)}}
.card h2{font-size:14px;font-weight:700;margin-bottom:12px;color:var(--cyan);
display:flex;align-items:center;gap:8px;letter-spacing:.3px}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;
background:linear-gradient(135deg,var(--cyan) 0%,var(--purple) 100%);color:#fff;border:0;
padding:12px 18px;border-radius:10px;font-family:inherit;font-size:14px;font-weight:600;
cursor:pointer;min-height:44px;transition:all .18s ease;
box-shadow:0 2px 12px rgba(0,212,255,.25);flex-shrink:0}
button:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(0,212,255,.4)}
button:active{transform:translateY(0) scale(.98)}
button:disabled{opacity:.45;cursor:not-allowed;transform:none;box-shadow:none}
button.sec{background:var(--card2);box-shadow:none;border:1px solid var(--border)}
button.ok{background:linear-gradient(135deg,var(--green),#059669)}
button.warn{background:linear-gradient(135deg,var(--orange),#d97706)}
button.dngr{background:linear-gradient(135deg,var(--red),#b91c1c)}
button.sm{padding:8px 12px;font-size:12px;min-height:36px}
input,textarea,select{width:100%;background:rgba(0,0,0,.35);border:1px solid var(--border);
border-radius:10px;padding:12px;color:var(--text);font-family:inherit;font-size:14px;
min-height:44px;outline:none;transition:border-color .15s}
input:focus,textarea:focus{border-color:var(--cyan);box-shadow:0 0 0 3px rgba(0,212,255,.15)}
.frow{display:flex;align-items:center;justify-content:space-between;gap:10px;
padding:12px;border-radius:10px;background:var(--card2);border:1px solid var(--border);margin-bottom:8px}
.frow .fname{font-weight:600;font-size:13px;word-break:break-all}
.frow .meta{font-size:11px;color:var(--dim);margin-top:2px}
.badge{display:inline-block;padding:2px 8px;border-radius:20px;font-size:10px;font-weight:700;letter-spacing:.3px;text-transform:uppercase}
.b-patch{background:rgba(16,185,129,.2);color:var(--green);border:1px solid rgba(16,185,129,.4)}
.b-orig{background:rgba(138,149,184,.15);color:var(--dim);border:1px solid rgba(138,149,184,.3)}
.url-card{background:rgba(0,212,255,.06);border:1px solid rgba(0,212,255,.3);
border-radius:12px;padding:14px;margin-bottom:10px}
.url-card .url-line{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.url-card .url-text{font-family:ui-monospace,'Courier New',monospace;font-size:13px;
color:var(--green);word-break:break-all;font-weight:600;flex:1}
.url-card .meta{font-size:10px;color:var(--dim);margin-bottom:8px;font-family:ui-monospace,monospace}
.url-card .replace-row{display:flex;gap:8px;align-items:center;margin-top:8px}
.url-card .replace-row input{flex:1;font-size:12px;padding:8px 10px;min-height:38px;font-family:ui-monospace,monospace}
.tag{display:inline-block;padding:2px 8px;border-radius:12px;font-size:10px;font-weight:600;
background:rgba(168,85,247,.2);color:var(--purple);border:1px solid rgba(168,85,247,.3);margin-right:4px}
.tag.xor{background:rgba(245,158,11,.2);color:var(--orange);border-color:rgba(245,158,11,.3)}
.tag.emu{background:rgba(16,185,129,.2);color:var(--green);border-color:rgba(16,185,129,.3)}
.tag.bf{background:rgba(239,68,68,.2);color:var(--red);border-color:rgba(239,68,68,.3)}
.kv{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px}
.kv .item{background:rgba(0,0,0,.25);padding:10px;border-radius:8px;border:1px solid var(--border)}
.kv .k{font-size:10px;color:var(--dim);text-transform:uppercase;letter-spacing:.5px;margin-bottom:2px}
.kv .v{font-size:13px;font-weight:600;word-break:break-all}
.toast{position:fixed;bottom:100px;left:50%;transform:translateX(-50%);
background:rgba(0,0,0,.9);border:1px solid var(--border);padding:12px 20px;
border-radius:12px;font-size:13px;font-weight:600;z-index:300;
box-shadow:0 4px 24px rgba(0,0,0,.5);animation:toastIn .25s ease;max-width:90vw;text-align:center}
@keyframes toastIn{from{opacity:0;transform:translate(-50%,20px)}to{opacity:1;transform:translate(-50%,0)}}
.toast.ok{border-color:var(--green);color:var(--green)}
.toast.err{border-color:var(--red);color:var(--red)}
.toast.hidden{display:none}
.bnav{position:fixed;bottom:0;left:0;right:0;z-index:40;
background:linear-gradient(180deg,rgba(7,11,36,.85) 0%,rgba(7,11,36,.98) 100%);
backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
border-top:1px solid var(--border);display:flex;justify-content:space-around;
padding:8px 0 max(8px,env(safe-area-inset-bottom))}
.bnav button{background:transparent;color:var(--dim);border-radius:10px;padding:6px 10px;
min-height:56px;flex-direction:column;gap:2px;font-size:10px;font-weight:600;
letter-spacing:.3px;box-shadow:none;flex:1;max-width:90px}
.bnav button.active{color:var(--cyan);box-shadow:none}
.bnav button .ico{font-size:18px;line-height:1}
.spinner{display:inline-block;width:14px;height:14px;border:2px solid rgba(255,255,255,.2);
border-top-color:var(--cyan);border-radius:50%;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.hidden{display:none!important}
.center{text-align:center}.mt{margin-top:12px}.dim{color:var(--dim);font-size:12px}
.empty{text-align:center;color:var(--dim);padding:24px;font-size:13px}
code{background:rgba(0,0,0,.35);padding:2px 6px;border-radius:4px;font-size:11px;font-family:ui-monospace,monospace}
.copy{background:var(--card2);color:var(--dim);padding:4px 8px;font-size:10px;min-height:24px;border-radius:6px;box-shadow:none}
.copy:hover{background:rgba(0,212,255,.2);color:var(--cyan);box-shadow:none}
</style>
</head>
<body>
<header class="hdr">
  <h1>🔥 SO Decryptor Pro</h1>
  <span class="ver">v4.0</span>
</header>
<div class="wrap">

  <div class="card">
    <h2>📤 Upload .so File</h2>
    <input type="file" id="fileInput" accept=".so">
    <button onclick="upload()" style="width:100%;margin-top:10px;">⬆ Upload</button>
  </div>

  <div class="card">
    <h2>📁 Files</h2>
    <div id="fileList"></div>
  </div>

  <div class="card hidden" id="urlsCard">
    <h2>🎯 Found URLs <span id="urlCount" class="tag" style="margin-left:auto;"></span></h2>
    <div id="urlsInfo"></div>
    <div id="urlsList"></div>
    <button onclick="findUrls()" class="sec mt" style="width:100%;">🔄 Re-scan</button>
  </div>

</div>

<nav class="bnav">
  <button onclick="scrollTo(0,0)" class="active"><span class="ico">📤</span>Upload</button>
  <button onclick="refreshFiles()"><span class="ico">📁</span>Files</button>
  <button onclick="scanCurrent()"><span class="ico">🔍</span>Scan</button>
  <button onclick="downloadCurrent()"><span class="ico">⬇</span>Download</button>
</nav>

<div class="toast hidden" id="toast"></div>

<script>
let TOKEN = localStorage.getItem('sd_token') || '';
let currentFile = null;
let lastUrls = [];

function authHeaders(){return TOKEN?{'X-Token':TOKEN}:{};}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function escapeAttr(s){return escapeHtml(s);}

function toast(msg, kind='ok'){
  const t=document.getElementById('toast');
  t.textContent=msg;t.className='toast '+kind;
  clearTimeout(t._tm);
  t._tm=setTimeout(()=>t.className='toast hidden',3000);
}

async function api(path, opts={}){
  const r=await fetch(path,{headers:{...authHeaders(),...(opts.headers||{})},...opts});
  return r.json().catch(()=>({ok:false,error:'invalid response'}));
}

async function upload(){
  const f=document.getElementById('fileInput').files[0];
  if(!f) return toast('Pick a file first','err');
  const fd=new FormData();fd.append('file',f);
  toast('Uploading...');
  const r=await fetch('/api/upload',{method:'POST',body:fd,headers:authHeaders()});
  const j=await r.json();
  if(j.ok){toast('✅ Uploaded: '+j.name);document.getElementById('fileInput').value='';refreshFiles();}
  else toast('❌ '+j.error,'err');
}

async function refreshFiles(){
  const j=await api('/api/files');
  const div=document.getElementById('fileList');
  div.innerHTML='';
  if(!j.files||j.files.length===0){
    div.innerHTML='<div class="empty">No files yet. Upload a .so</div>';
    return;
  }
  j.files.forEach(f=>{
    const row=document.createElement('div');
    row.className='frow';
    row.innerHTML=`
      <div style="min-width:0;flex:1;">
        <div class="fname">${escapeHtml(f.name)}</div>
        <div class="meta">${f.size.toLocaleString()} bytes
          ${f.patched?'<span class="badge b-patch">patched</span>':'<span class="badge b-orig">original</span>'}
        </div>
      </div>
      <div style="display:flex;gap:6px;flex-shrink:0;">
        <button class="sm ok" onclick="selectFile('${escapeAttr(f.name)}')">Scan</button>
      </div>`;
    div.appendChild(row);
  });
}

async function selectFile(name){
  currentFile=name;
  toast('Analyzing '+name+'...');
  await findUrls();
}

async function scanCurrent(){
  if(!currentFile) return toast('Select a file first','err');
  await findUrls();
}

async function findUrls(){
  if(!currentFile) return toast('Select a file first','err');
  const card=document.getElementById('urlsCard');
  card.classList.remove('hidden');
  document.getElementById('urlsInfo').innerHTML='<div class="dim"><span class="spinner"></span> Scanning .rodata + emulating decrypt routines...</div>';
  document.getElementById('urlsList').innerHTML='';
  const j=await api('/api/find_urls?name='+encodeURIComponent(currentFile));
  if(!j.ok){
    document.getElementById('urlsInfo').innerHTML='<div style="color:var(--red)">❌ '+escapeHtml(j.error)+'</div>';
    return;
  }
  lastUrls=j.urls;
  document.getElementById('urlCount').textContent=j.count+' URLs';
  document.getElementById('urlsInfo').innerHTML=`
    <div class="kv">
      <div class="item"><div class="k">File</div><div class="v">${escapeHtml(currentFile)}</div></div>
      <div class="item"><div class="k">URLs found</div><div class="v">${j.count}</div></div>
    </div>`;
  if(j.count===0){
    document.getElementById('urlsList').innerHTML='<div class="empty">No URLs decrypted. Tool tried: adrp+add+bl xref → Unicorn emulation → XOR brute-force. If file uses AES/obfuscated key, manual analysis needed.</div>';
    return;
  }
  renderUrls();
  card.scrollIntoView({behavior:'smooth',block:'start'});
}

function renderUrls(){
  const div=document.getElementById('urlsList');
  div.innerHTML='';
  lastUrls.forEach((u,i)=>{
    const card=document.createElement('div');
    card.className='url-card';
    const ttype=u.transform?.type||'unknown';
    let tagCls=ttype.includes('xor')?'xor':'';
    let sourceCls=u.source==='emulation'?'emu':'bf';
    let transformLabel=ttype;
    if(ttype==='xor_single') transformLabel='XOR single (0x'+u.transform.key.toString()+'... key '+u.transform.key+' bytes)';
    if(ttype==='xor_repeat') transformLabel='XOR repeat (key len '+u.transform.period+')';
    card.innerHTML=`
      <div class="url-line">
        <div class="url-text">${escapeHtml(u.url)}</div>
        <button class="copy" onclick="copyText('${escapeAttr(u.url).replace(/'/g,"\\'")}')">📋</button>
      </div>
      <div class="meta">
        <span class="tag ${sourceCls}">${u.source==='emulation'?'Unicorn':'XOR-bf'}</span>
        <span class="tag ${tagCls}">${escapeHtml(transformLabel)}</span>
        <span>vaddr 0x${u.rodata_vaddr.toString(16)} · file+0x${u.file_offset.toString(16)} · len ${u.cipher_len}/${u.max_length}</span>
      </div>
      <div class="replace-row">
        <input id="newurl${i}" type="text" placeholder="new URL (https://...) — max ${u.max_length - 1} chars">
        <button class="sm ok" onclick="doReplace(${i})">💾 Replace</button>
      </div>
    `;
    div.appendChild(card);
  });
}

function copyText(t){
  navigator.clipboard?.writeText(t).then(()=>toast('📋 Copied')).catch(()=>toast('Copy failed','err'));
}

async function doReplace(idx){
  const input=document.getElementById('newurl'+idx);
  const newUrl=input.value.trim();
  if(!newUrl) return toast('Enter new URL','err');
  if(!/^https?:\/\//.test(newUrl)) return toast('URL must start with http(s)://','err');
  const u=lastUrls[idx];
  toast('Patching...');
  const r=await fetch('/api/replace_url',{
    method:'POST',
    headers:{...authHeaders(),'Content-Type':'application/json'},
    body:JSON.stringify({name:currentFile,rodata_vaddr:u.rodata_vaddr,new_url:newUrl}),
  });
  const j=await r.json();
  if(!j.ok){toast('❌ '+j.error,'err');return;}
  toast('✅ '+j.message);
  setTimeout(()=>downloadCurrent(),300);
}

function downloadCurrent(){
  if(!currentFile) return toast('Select a file first','err');
  window.location='/api/download?name='+encodeURIComponent(currentFile)+
    (TOKEN?'&token='+encodeURIComponent(TOKEN):'');
}

refreshFiles();
</script>
</body>
</html>
"""

# ================= ENTRY =================
if __name__ == "__main__":
    print(f"🔥 SO Decryptor Pro v4")
    print(f"   → http://{HOST}:{PORT}")
    print(f"   → workspace: {WORK}")
    print(f"   → auth: {'ENABLED' if AUTH_TOKEN else 'disabled'}")
    app.run(host=HOST, port=PORT, threaded=True, debug=False)
