#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import ssl
import sys
import json
import math
import time
import base64
import random
import secrets
import shutil
import socket
import hashlib
import platform
import ipaddress
import threading
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

if os.name == "nt":
    os.system("")
    import msvcrt
    import winsound
else:
    import tty
    import termios
    import select

# ==============================================================================
# CORES TRUECOLOR 24-BIT & CONTROLE DE TERMINAL (60 FPS + ÁUDIO)
# ==============================================================================

ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
TARGET_FPS = 60.0
FRAME_TIME = 1.0 / TARGET_FPS


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def vlen(text: str) -> int:
    return len(strip_ansi(text))


def fg(r: int, g: int, b: int) -> str:
    return f"\033[38;2;{r};{g};{b}m"


def bg(r: int, g: int, b: int) -> str:
    return f"\033[48;2;{r};{g};{b}m"


RESET = "\033[0m"
BOLD = "\033[1m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
ALT_ON = "\033[?1049h"
ALT_OFF = "\033[?1049l"
MOUSE_ON = "\033[?1000h\033[?1006h"
MOUSE_OFF = "\033[?1000l\033[?1006l"
CLEAR = "\033[2J\033[H"
HOME = "\033[H"

C_RED = fg(235, 25, 40)
C_RED_BRIGHT = fg(255, 55, 65)
C_RED_DARK = fg(125, 12, 22)
BG_RED_DARK = bg(55, 8, 14)
BG_CARD_SEL = bg(38, 12, 16)

C_WHITE = f"{BOLD}{fg(255, 255, 255)}"
C_SOFT_WHITE = fg(225, 225, 232)
C_GRAY_LIGHT = fg(165, 165, 175)
C_GRAY_MID = fg(105, 105, 115)
C_GRAY_DARK = fg(58, 58, 66)
C_BORDER = fg(75, 75, 85)


def play_sfx(pattern: list[tuple[int, int]]) -> None:
    if os.name != "nt":
        return

    def _worker():
        for freq, dur in pattern:
            try:
                winsound.Beep(freq, dur)
            except RuntimeError:
                pass

    threading.Thread(target=_worker, daemon=True).start()


def set_title(title: str) -> None:
    sys.stdout.write(f"\033]0;{title}\007")
    sys.stdout.flush()


def term_size() -> tuple[int, int]:
    s = shutil.get_terminal_size((120, 32))
    return max(s.columns, 98), max(s.lines, 28)


def pad_right(text: str, width: int) -> str:
    diff = width - vlen(text)
    return text + (" " * max(0, diff))


def truncate_ansi(text: str, max_w: int) -> str:
    if vlen(text) <= max_w:
        return text
    raw = strip_ansi(text)
    return raw[: max(0, max_w - 1)] + "…"


def sync_frame(frame_start: float) -> None:
    elapsed = time.perf_counter() - frame_start
    remaining = FRAME_TIME - elapsed
    if remaining > 0:
        time.sleep(remaining)


# ==============================================================================
# EXPORTAÇÃO DE RELATÓRIOS (.TXT / .JSON) — COMPATÍVEL COM .EXE
# ==============================================================================

def save_report(mod: dict, target: str, results: list[str], fmt: str) -> Path:
    base_dir = (
        Path(sys.executable).resolve().parent
        if getattr(sys, "frozen", False)
        else Path(__file__).resolve().parent
    )
    reports_dir = base_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now()
    ts_file = now.strftime("%Y%m%d_%H%M%S")
    ts_human = now.strftime("%Y-%m-%d %H:%M:%S")
    safe_mod = re.sub(r"[^a-zA-Z0-9_-]", "_", mod["fn"].lower())
    clean_lines = [strip_ansi(line).rstrip() for line in results]

    filename = f"nyxtools_{safe_mod}_{ts_file}.{fmt}"
    filepath = reports_dir / filename

    if fmt == "json":
        payload = {
            "tool": "NyxTools OSINT & Recon Framework",
            "version": "3.4.0",
            "timestamp": now.isoformat(),
            "module": {
                "code": mod["code"],
                "title": mod["title"],
                "tag": mod["tag"],
                "description": mod["desc"],
            },
            "target": target or "local",
            "results": [line for line in clean_lines if line.strip()],
        }
        filepath.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    else:
        divider = "=" * 68
        header = [
            divider,
            f"NYXTOOLS // RELATÓRIO OPERACIONAL [{mod['tag']}]",
            divider,
            f"Módulo    : {mod['title']} ({mod['desc']})",
            f"Alvo      : {target or 'Ambiente Local'}",
            f"Data/Hora : {ts_human}",
            divider,
            "",
        ]
        body = "\n".join(header + clean_lines + ["", divider])
        filepath.write_text(body, encoding="utf-8")

    return filepath


# ==============================================================================
# LEITURA DE TECLADO + MOUSE
# ==============================================================================

def read_event(timeout: float = 0.05):
    if os.name == "nt":
        end = time.perf_counter() + timeout
        while time.perf_counter() < end:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    ext = msvcrt.getwch()
                    mapping = {"H": "UP", "P": "DOWN", "K": "LEFT", "M": "RIGHT"}
                    return ("KEY", mapping.get(ext, ""))
                if ch == "\r":
                    return ("KEY", "ENTER")
                if ch == "\x1b":
                    return ("KEY", "ESC")
                if ch == "\x08":
                    return ("KEY", "BACKSPACE")
                if ch == "\t":
                    return ("KEY", "TAB")
                return ("KEY", ch)
            time.sleep(0.005)
        return None
    else:
        fd = sys.stdin.fileno()
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return None
        data = os.read(fd, 32).decode("utf-8", errors="ignore")
        if data.startswith("\x1b[<"):
            m = re.match(r"\x1b\[<(\d+);(\d+);(\d+)([Mm])", data)
            if m and m.group(4) == "M" and m.group(1) == "0":
                return ("MOUSE", int(m.group(2)), int(m.group(3)))
            return None
        if data == "\x1b[A":
            return ("KEY", "UP")
        if data == "\x1b[B":
            return ("KEY", "DOWN")
        if data == "\x1b[D":
            return ("KEY", "LEFT")
        if data == "\x1b[C":
            return ("KEY", "RIGHT")
        if data in ("\r", "\n"):
            return ("KEY", "ENTER")
        if data == "\x1b":
            return ("KEY", "ESC")
        if data in ("\x7f", "\x08"):
            return ("KEY", "BACKSPACE")
        if data == "\t":
            return ("KEY", "TAB")
        return ("KEY", data[0])


def wait_any_key() -> None:
    while True:
        if read_event(0.05) is not None:
            return


# ==============================================================================
# ATO 1 — CHUVA DIGITAL 60 FPS
# ==============================================================================

def act1_digital_rain(duration: float = 2.3) -> None:
    cols, rows = term_size()
    glyphs = "0123456789ABCDEFXYZ#$@%&*+-=<>[]{}|/\\"
    active_cols = list(range(1, cols - 1, 2))
    drops = {
        c: [random.uniform(-rows, 0), random.uniform(0.45, 0.95), random.randint(9, 18)]
        for c in active_cols
    }
    grid_chars = [[random.choice(glyphs) for _ in range(cols)] for _ in range(rows)]

    t0 = time.perf_counter()
    while time.perf_counter() - t0 < duration:
        f0 = time.perf_counter()
        cols, rows = term_size()
        buf = [[" " for _ in range(cols)] for _ in range(rows)]

        for c, d in list(drops.items()):
            if c >= cols:
                continue
            hy = int(d[0])
            tlen = d[2]
            for off in range(tlen):
                y = hy - off
                if 0 <= y < rows:
                    if off == 0 or random.random() < 0.03:
                        grid_chars[y][c] = random.choice(glyphs)
                    ch = grid_chars[y][c]
                    if off == 0:
                        color = f"{BOLD}{fg(255, 255, 255)}"
                    elif off == 1:
                        color = f"{BOLD}{fg(255, 160, 170)}"
                    else:
                        ratio = (off - 1) / max(1, tlen - 1)
                        r = int(240 * (1 - ratio) + 35 * ratio)
                        g = int(18 * (1 - ratio))
                        b = int(32 * (1 - ratio) + 5 * ratio)
                        color = fg(r, g, b)
                    buf[y][c] = f"{color}{ch}{RESET}"

            d[0] += d[1]
            if hy - tlen > rows:
                d[0] = random.uniform(-12, -1)
                d[1] = random.uniform(0.45, 0.95)
                d[2] = random.randint(9, 18)

        sys.stdout.write(HOME + "\n".join("".join(r) for r in buf))
        sys.stdout.flush()
        sync_frame(f0)


# ==============================================================================
# ATO 2 — OLHO DE VIGILÂNCIA HD (68x28 SUB-PIXELS + ÁUDIO)
# ==============================================================================

def lerp_rgb(c1: tuple[int, int, int], c2: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    t = max(0.0, min(1.0, t))
    return (
        int(c1[0] + (c2[0] - c1[0]) * t),
        int(c1[1] + (c2[1] - c1[1]) * t),
        int(c1[2] + (c2[2] - c1[2]) * t),
    )


def render_eye_hd(pupil_dx: float, lid_open: float = 1.0) -> list[str]:
    W, H = 68, 28
    cx, cy = W / 2.0, H / 2.0

    C_BG = (0, 0, 0)
    C_RIM = (255, 255, 255)
    C_RIM_SOFT = (180, 180, 190)
    C_SCLERA_CENTER = (44, 44, 52)
    C_SCLERA_EDGE = (20, 20, 25)
    C_IRIS_RING = (255, 45, 55)
    C_IRIS_MID = (195, 12, 24)
    C_IRIS_DEEP = (95, 0, 12)
    C_PUPIL = (4, 4, 6)
    C_GLINT = (255, 255, 255)

    px = [[C_BG for _ in range(W)] for _ in range(H)]
    rx = 31.0
    ry_max = 11.2 * max(0.06, lid_open)

    for y in range(H):
        for x in range(W):
            nx = (x - cx + 0.5) / rx
            if abs(nx) <= 1.0:
                envelope = ry_max * ((1.0 - nx ** 2) ** 0.78)
                dy = abs(y - cy + 0.5)
                if dy <= envelope + 0.6:
                    dist_to_edge = envelope - dy
                    if dist_to_edge < -0.1:
                        px[y][x] = C_RIM_SOFT
                    elif dist_to_edge <= 1.45 or abs(nx) >= 0.94:
                        px[y][x] = C_RIM
                    else:
                        shade_t = min(1.0, (dy / max(1.0, envelope)) ** 1.6 + (abs(nx) ** 2.2) * 0.6)
                        px[y][x] = lerp_rgb(C_SCLERA_CENTER, C_SCLERA_EDGE, shade_t)

    ix = cx + pupil_dx
    iy = cy
    iris_r = 9.2
    pupil_r = 3.8

    for y in range(H):
        for x in range(W):
            if px[y][x] not in (C_BG, C_RIM, C_RIM_SOFT):
                dist = (((x - ix + 0.5) / 1.05) ** 2 + (y - iy + 0.5) ** 2) ** 0.5
                if dist <= iris_r:
                    if dist <= pupil_r:
                        px[y][x] = C_PUPIL
                    elif dist <= pupil_r + 0.8:
                        px[y][x] = lerp_rgb(C_PUPIL, C_IRIS_DEEP, (dist - pupil_r) / 0.8)
                    elif dist >= iris_r - 1.3:
                        px[y][x] = C_IRIS_RING
                    else:
                        t_iris = (dist - pupil_r) / (iris_r - pupil_r)
                        px[y][x] = lerp_rgb(C_IRIS_DEEP, C_IRIS_MID, t_iris)

    glint_main = [
        (int(round(ix - 3.2)), int(round(iy - 3.2))),
        (int(round(ix - 2.2)), int(round(iy - 3.2))),
        (int(round(ix - 3.2)), int(round(iy - 2.2))),
        (int(round(ix - 2.2)), int(round(iy - 2.2))),
        (int(round(ix + 2.8)), int(round(iy + 2.5))),
    ]
    for gx, gy in glint_main:
        if 0 <= gy < H and 0 <= gx < W:
            if px[gy][gx] not in (C_BG, C_RIM, C_RIM_SOFT):
                px[gy][gx] = C_GLINT

    lines = []
    for y in range(0, H, 2):
        row = []
        for x in range(W):
            t, b = px[y][x], px[y + 1][x]
            if t == C_BG and b == C_BG:
                row.append(" ")
            else:
                row.append(f"{fg(*t)}{bg(*b)}▀{RESET}")
        lines.append("".join(row))
    return lines


def act2_surveillance_eye() -> None:
    sys.stdout.write(CLEAR)
    sys.stdout.flush()
    play_sfx([(220, 60), (330, 80)])

    total_frames = 115
    for f in range(total_frames):
        f0 = time.perf_counter()
        cols, rows = term_size()
        t = f / (total_frames - 1)

        if f == 92:
            play_sfx([(680, 35)])

        if f < 14:
            lid = math.sin((f / 14.0) * (math.pi / 2))
        elif 92 <= f <= 96:
            lid = max(0.08, 1.0 - ((f - 92) / 4.0) * 0.92)
        elif 97 <= f <= 101:
            lid = max(0.08, ((f - 97) / 4.0) * 0.92 + 0.08)
        else:
            lid = 1.0

        if f < 18:
            dx = 0.0
        elif f > 90:
            dx = 0.0
        else:
            phase = ((f - 18) / 72.0) * (2.0 * math.pi)
            dx = -10.5 * math.sin(phase)

        eye = render_eye_hd(dx, lid)
        dots = "." * ((f // 12) % 4)
        caption = (
            f"{C_GRAY_LIGHT}OLHO DE VIGILÂNCIA {C_RED}// "
            f"{C_WHITE}ANALISANDO AMBIENTE{dots:<3}{RESET}"
        )

        scan_w = 42
        pos = int(((math.sin(t * math.pi * 4) + 1) / 2) * (scan_w - 6))
        bar_chars = [
            f"{C_RED_BRIGHT}━{RESET}" if pos <= i < pos + 6 else f"{C_GRAY_DARK}─{RESET}"
            for i in range(scan_w)
        ]

        block = eye + ["", caption, "".join(bar_chars)]
        top_pad = max(0, (rows - len(block)) // 2)
        out = [""] * top_pad
        for line in block:
            lpad = max(0, (cols - vlen(line)) // 2)
            out.append((" " * lpad) + line)
        while len(out) < rows:
            out.append("")

        sys.stdout.write(HOME + "\n".join(out[:rows]))
        sys.stdout.flush()
        sync_frame(f0)


# ==============================================================================
# BANNER ANSI SHADOW COM DEGRADÊ DIAGONAL + EFEITO REMIX
# ==============================================================================

BANNER_RAW = [
    "███╗   ██╗██╗   ██╗██╗  ██╗████████╗ ██████╗  ██████╗ ██╗     ███████╗",
    "████╗  ██║╚██╗ ██╔╝╚██╗██╔╝╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██╔════╝",
    "██╔██╗ ██║ ╚████╔╝  ╚███╔╝    ██║   ██║   ██║██║   ██║██║     ███████╗",
    "██║╚██╗██║  ╚██╔╝   ██╔██╗    ██║   ██║   ██║██║   ██║██║     ╚════██║",
    "██║ ╚████║   ██║   ██╔╝ ██╗   ██║   ╚██████╔╝╚██████╔╝███████╗███████║",
    "╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚══════╝",
]


def get_colored_banner() -> list[str]:
    h = len(BANNER_RAW)
    w = max(len(r) for r in BANNER_RAW)
    out_lines = []
    for y, row in enumerate(BANNER_RAW):
        ny = (h - 1 - y) / max(1, h - 1)
        chars = []
        for x, ch in enumerate(row):
            if ch == "█":
                nx = x / max(1, w - 1)
                t = nx * 0.65 + ny * 0.35
                r = int(230 + (255 - 230) * t)
                g = int(15 + (255 - 15) * t)
                b = int(30 + (255 - 30) * t)
                chars.append(f"{BOLD}{fg(r, g, b)}{ch}{RESET}")
            elif ch in "╔╗╚╝═║":
                chars.append(f"{fg(95, 10, 22)}{ch}{RESET}")
            else:
                chars.append(ch)
        out_lines.append("".join(chars))
    return out_lines


def render_remix_banner_frame(progress: float) -> list[str]:
    h = len(BANNER_RAW)
    w = max(len(r) for r in BANNER_RAW)
    scramble_pool = "01#$@%&*+=<>[]{}|/\\░▒▓"
    out_lines = []

    for y, row in enumerate(BANNER_RAW):
        ny = (h - 1 - y) / max(1, h - 1)
        chars = []
        for x, ch in enumerate(row):
            if ch == " ":
                chars.append(" ")
                continue
            nx = x / max(1, w - 1)
            lock_threshold = nx * 0.72 + (y / h) * 0.12
            if progress >= lock_threshold + 0.16:
                if ch == "█":
                    t = nx * 0.65 + ny * 0.35
                    r = int(230 + (255 - 230) * t)
                    g = int(15 + (255 - 15) * t)
                    b = int(30 + (255 - 30) * t)
                    chars.append(f"{BOLD}{fg(r, g, b)}{ch}{RESET}")
                else:
                    chars.append(f"{fg(95, 10, 22)}{ch}{RESET}")
            elif progress >= lock_threshold - 0.18:
                glitch_ch = random.choice(scramble_pool)
                if random.random() < 0.35:
                    chars.append(f"{BOLD}{fg(255, 255, 255)}{glitch_ch}{RESET}")
                elif random.random() < 0.75:
                    chars.append(f"{fg(235, 25, 40)}{glitch_ch}{RESET}")
                else:
                    chars.append(f"{fg(90, 90, 100)}{glitch_ch}{RESET}")
            else:
                chars.append(" ")
        out_lines.append("".join(chars))
    return out_lines


# ==============================================================================
# ATO 3 — TELA DE BOOT COM REMIX + PROGRESS BAR + ÁUDIO
# ==============================================================================

def act3_boot_screen() -> None:
    sys.stdout.write(CLEAR)
    sys.stdout.flush()
    play_sfx([(440, 30), (587, 30), (784, 35), (1046, 55)])

    subtitle = f"{C_RED}◈ {C_GRAY_LIGHT}OSINT & RECON FRAMEWORK {C_RED}// {C_WHITE}EDIÇÃO TÁTICA {C_RED}◈{RESET}"
    meta = f"{C_GRAY_MID}v3.4.0  •  15 Módulos Nativos  •  Suporte Teclado 60% (WASD){RESET}"

    boot_steps = [
        "Inicializando núcleo NyxCore",
        "Carregando suíte de Rede, Web & SSL",
        "Conectando resolvers OSINT (RDAP / BrasilAPI / crt.sh)",
        "Preparando diretório de relatórios e layout 60% (WASD)",
    ]

    remix_frames = 54
    for f in range(remix_frames + 1):
        f0 = time.perf_counter()
        cols, rows = term_size()
        prog = f / remix_frames
        banner_frame = render_remix_banner_frame(prog) if f < remix_frames else get_colored_banner()

        block = list(banner_frame)
        if prog > 0.65:
            block += ["", subtitle, meta]

        top_pad = max(0, (rows - 16) // 2)
        out = [""] * top_pad
        for line in block:
            lpad = max(0, (cols - vlen(line)) // 2)
            out.append((" " * lpad) + line)
        while len(out) < rows:
            out.append("")

        sys.stdout.write(HOME + "\n".join(out[:rows]))
        sys.stdout.flush()
        sync_frame(f0)

    banner = get_colored_banner()
    total_bar_frames = 48
    for f in range(total_bar_frames + 1):
        f0 = time.perf_counter()
        cols, rows = term_size()
        pct = int((f / total_bar_frames) * 100)
        done_count = min(len(boot_steps), int((f / total_bar_frames) * len(boot_steps)) + (1 if f > 0 else 0))

        bar_len = 30
        filled = int((pct / 100) * bar_len)
        bar = f"{C_RED}{'█' * filled}{C_GRAY_DARK}{'░' * (bar_len - filled)}{RESET}"

        logs_formatted = []
        for idx in range(done_count):
            left = f"{C_RED}▸ {C_SOFT_WHITE}{boot_steps[idx]}{RESET}"
            right = f"{C_WHITE}[ OK ]{RESET}"
            gap = 58 - vlen(left)
            logs_formatted.append(f"{left}{' ' * max(2, gap)}{right}")

        prog_line = f"{C_GRAY_LIGHT}MÓDULOS  {bar}  {C_WHITE}{pct:>3}%{RESET}"
        warn_line = f"{C_RED_BRIGHT}⚠ {C_GRAY_LIGHT}Uso estritamente autorizado {C_RED}// {C_GRAY_MID}Auditoria e inteligência aberta{RESET}"
        prompt_line = (
            f"{C_WHITE}Pressione qualquer tecla para acessar o painel...{RESET}"
            if pct == 100
            else f"{C_GRAY_MID}Calibrando módulos operacionais...{RESET}"
        )

        block = banner + ["", subtitle, meta, "", ""] + logs_formatted + ["", prog_line, "", warn_line, "", prompt_line]
        top_pad = max(0, (rows - len(block)) // 2)
        out = [""] * top_pad
        for line in block:
            lpad = max(0, (cols - vlen(line)) // 2)
            out.append((" " * lpad) + line)
        while len(out) < rows:
            out.append("")

        sys.stdout.write(HOME + "\n".join(out[:rows]))
        sys.stdout.flush()
        sync_frame(f0)

    play_sfx([(523, 45), (659, 45), (784, 90)])
    wait_any_key()


# ==============================================================================
# CATEGORIAS E MÓDULOS
# ==============================================================================

CATEGORIES = [
    {
        "id": "01",
        "name": "INÍCIO",
        "desc": "Acesso rápido às ferramentas mais utilizadas",
        "modules": [
            {"code": "01", "title": "PORT SCANNER", "desc": "Varredura TCP multi-thread com detecção de serviço", "tag": "REDE", "fn": "portscan"},
            {"code": "02", "title": "GEO IP & ASN", "desc": "Localização, ISP, organização e ASN de um IP", "tag": "OSINT", "fn": "geoip"},
            {"code": "03", "title": "RDAP / WHOIS", "desc": "Registro, status e expiração de domínio via RDAP", "tag": "OSINT", "fn": "rdap"},
            {"code": "04", "title": "SUBDOMÍNIOS", "desc": "Enumeração passiva via Certificate Transparency", "tag": "OSINT", "fn": "subdomains"},
            {"code": "05", "title": "AUDITOR HTTP", "desc": "Analisa cabeçalhos de segurança e servidor web", "tag": "WEB", "fn": "headers"},
            {"code": "06", "title": "CNPJ & CEP BR", "desc": "Consulta Receita Federal e endereços (BrasilAPI)", "tag": "OSINT", "fn": "brasilapi"},
        ],
    },
    {
        "id": "02",
        "name": "REDE & SCAN",
        "desc": "Diagnóstico de conectividade, portas e sub-redes",
        "modules": [
            {"code": "01", "title": "PORT SCANNER", "desc": "Varredura TCP simultânea nas portas principais", "tag": "SCAN", "fn": "portscan"},
            {"code": "02", "title": "MONITOR PING", "desc": "Testa latência ICMP e perda de pacotes do alvo", "tag": "REDE", "fn": "ping"},
            {"code": "03", "title": "CALC SUB-REDE", "desc": "Calcula máscara, broadcast e hosts de bloco CIDR", "tag": "REDE", "fn": "subnet"},
            {"code": "04", "title": "MEU IP & REDE", "desc": "Identifica hostname, IP local e IP público WAN", "tag": "REDE", "fn": "myip"},
        ],
    },
    {
        "id": "03",
        "name": "WEB & SSL",
        "desc": "Inspeção de servidores web, certificados e banners",
        "modules": [
            {"code": "01", "title": "AUDITOR HTTP", "desc": "Checa HSTS, CSP, X-Frame e headers expostos", "tag": "WEB", "fn": "headers"},
            {"code": "02", "title": "INSPETOR SSL/TLS", "desc": "Validade, emissor e protocolo do certificado TLS", "tag": "SSL", "fn": "sslinfo"},
            {"code": "03", "title": "BANNER GRABBER", "desc": "Captura resposta bruta de serviço em porta TCP", "tag": "RECON", "fn": "banner"},
            {"code": "04", "title": "RESOLVER DNS", "desc": "Consulta endereços IPv4/IPv6 e reverso PTR", "tag": "DNS", "fn": "dns"},
        ],
    },
    {
        "id": "04",
        "name": "OSINT & INTEL",
        "desc": "Inteligência de fontes abertas, domínios e registros",
        "modules": [
            {"code": "01", "title": "GEO IP & ASN", "desc": "Geolocalização, provedor e sistema autônomo", "tag": "OSINT", "fn": "geoip"},
            {"code": "02", "title": "RDAP / WHOIS", "desc": "Dados oficiais de registro e datas de domínio", "tag": "OSINT", "fn": "rdap"},
            {"code": "03", "title": "SUBDOMÍNIOS", "desc": "Descoberta passiva de hosts via logs crt.sh", "tag": "OSINT", "fn": "subdomains"},
            {"code": "04", "title": "CNPJ & CEP BR", "desc": "Consulta cadastral pública via BrasilAPI", "tag": "BRASIL", "fn": "brasilapi"},
        ],
    },
    {
        "id": "05",
        "name": "CRIPTO & ENCODE",
        "desc": "Hashes criptográficos, codificadores e entropia",
        "modules": [
            {"code": "01", "title": "MULTI-HASH", "desc": "Gera MD5, SHA-1, SHA-256 e SHA-512 de string", "tag": "HASH", "fn": "hash"},
            {"code": "02", "title": "CODEC B64/HEX", "desc": "Codifica e decodifica Base64, Hex e URL", "tag": "CODEC", "fn": "codec"},
            {"code": "03", "title": "KEYGEN ENTROPY", "desc": "Gera chaves hexadecimais e tokens seguros", "tag": "CRIPTO", "fn": "keygen"},
        ],
    },
    {
        "id": "06",
        "name": "SISTEMA",
        "desc": "Telemetria local da máquina e ambiente de execução",
        "modules": [
            {"code": "01", "title": "TELEMETRIA OS", "desc": "Sistema operacional, arquitetura, CPU e Python", "tag": "HOST", "fn": "sysinfo"},
            {"code": "02", "title": "MEU IP & REDE", "desc": "Resumo rápido de interfaces locais e IP externo", "tag": "HOST", "fn": "myip"},
        ],
    },
]


# ==============================================================================
# ATO 4 — DASHBOARD TUI MASTER-DETAIL (OTIMIZADO PARA TECLADO 60%)
# ==============================================================================

def draw_dashboard(
    cat_idx: int,
    mod_idx: int,
    search_query: str = "",
    search_mode: bool = False,
) -> dict:
    cols, rows = term_size()
    win_w = min(cols - 2, 120)
    win_h = min(rows - 2, 31)
    left_margin = max(0, (cols - win_w) // 2)
    top_margin = max(0, (rows - win_h) // 2)

    sidebar_w = 24
    main_w = win_w - sidebar_w - 3

    current_cat = CATEGORIES[cat_idx]
    if search_query:
        seen = set()
        all_mods = []
        for c in CATEGORIES[1:]:
            for m in c["modules"]:
                if m["title"] not in seen and (
                    search_query.lower() in m["title"].lower()
                    or search_query.lower() in m["desc"].lower()
                    or search_query.lower() in m["tag"].lower()
                ):
                    seen.add(m["title"])
                    all_mods.append(m)
        modules = all_mods
        header_title = f"BUSCA: '{search_query.upper()}'"
        header_desc = f"{len(modules)} módulo(s) encontrado(s)"
    else:
        modules = current_cat["modules"]
        header_title = f"{current_cat['id']} // {current_cat['name']}"
        header_desc = current_cat["desc"]

    if modules:
        mod_idx = max(0, min(mod_idx, len(modules) - 1))
    else:
        mod_idx = 0

    unique_total = len({m["title"] for c in CATEGORIES[1:] for m in c["modules"]})
    click_map = {"cats": [], "cards": []}

    lines = []
    lines.append(f"{C_BORDER}┌{'─' * (win_w - 2)}┐{RESET}")

    top_left = f" {C_RED}◈ {C_WHITE}NYXTOOLS{RESET}"
    top_mid = (
        f"{C_GRAY_MID}[{C_WHITE}WASD{C_GRAY_MID}] Mover  "
        f"[{C_WHITE}1-6{C_GRAY_MID}/{C_WHITE}Tab{C_GRAY_MID}] Cat  "
        f"[{C_WHITE}/{C_GRAY_MID}] Buscar  "
        f"[{C_WHITE}Enter{C_GRAY_MID}] Abrir  "
        f"[{C_WHITE}Q{C_GRAY_MID}] Sair{RESET}"
    )
    top_right = f"{C_WHITE}{unique_total} {C_GRAY_LIGHT}FERRAMENTAS {RESET}"
    mid_space = max(1, (win_w - 2 - vlen(top_left) - vlen(top_mid) - vlen(top_right)) // 2)
    rem_space = max(1, win_w - 2 - vlen(top_left) - vlen(top_mid) - vlen(top_right) - mid_space)
    lines.append(
        f"{C_BORDER}│{RESET}{top_left}{' ' * mid_space}{top_mid}{' ' * rem_space}{top_right}{C_BORDER}│{RESET}"
    )

    lines.append(f"{C_BORDER}├{'─' * sidebar_w}┬{'─' * main_w}┤{RESET}")

    body_h = win_h - 6
    side_lines = [f" {C_GRAY_MID}CATEGORIAS (1-6){RESET}", ""]
    for idx, cat in enumerate(CATEGORIES):
        row_screen_y = top_margin + len(lines) + len(side_lines) + 1
        click_map["cats"].append((left_margin + 2, left_margin + sidebar_w, row_screen_y, idx))

        if idx == cat_idx and not search_query:
            label = (
                f"{BG_RED_DARK}{C_RED_BRIGHT} ▸ {C_WHITE}[{idx+1}] {cat['name']}"
                f"{' ' * max(0, sidebar_w - 8 - len(cat['name']))}{RESET}"
            )
        else:
            label = f"   {C_RED}[{idx+1}] {C_GRAY_LIGHT}{cat['name']}{RESET}"
        side_lines.append(pad_right(label, sidebar_w))

    while len(side_lines) < body_h:
        side_lines.append(" " * sidebar_w)

    right_lines = [f"  {C_WHITE}{header_title}{RESET}", f"  {C_GRAY_MID}{header_desc}{RESET}", ""]
    card_w = (main_w - 6) // 2
    card_inner = card_w - 2

    if not modules:
        right_lines.append(f"  {C_RED}Nenhum módulo encontrado para '{search_query}'.{RESET}")
    else:
        for row_i in range(0, len(modules), 2):
            pair = modules[row_i : row_i + 2]
            card_blocks = []

            for col_offset, mod in enumerate(pair):
                abs_m_idx = row_i + col_offset
                is_sel = abs_m_idx == mod_idx

                b_col = C_RED_BRIGHT if is_sel else C_BORDER
                bg_fill = BG_CARD_SEL if is_sel else ""
                title_col = C_WHITE if is_sel else C_SOFT_WHITE
                code_col = C_RED_BRIGHT if is_sel else C_RED

                c_top = f"{b_col}┌{'─' * card_inner}┐{RESET}"
                c_l1 = (
                    f"{b_col}│{RESET}{bg_fill} {code_col}{mod['code']} {title_col}{mod['title']}"
                    f"{' ' * max(0, card_inner - 4 - len(mod['title']))}{RESET}{b_col}│{RESET}"
                )
                desc_txt = truncate_ansi(mod["desc"], card_inner - 2)
                c_l2 = (
                    f"{b_col}│{RESET}{bg_fill} {C_GRAY_LIGHT}{desc_txt}"
                    f"{' ' * max(0, card_inner - 1 - vlen(desc_txt))}{RESET}{b_col}│{RESET}"
                )
                tag_str = f"{C_RED}[ {C_WHITE}{mod['tag']} {C_RED}]"
                c_l3 = (
                    f"{b_col}│{RESET}{bg_fill} {tag_str}"
                    f"{' ' * max(0, card_inner - 1 - vlen(tag_str))}{RESET}{b_col}│{RESET}"
                )
                c_bot = f"{b_col}└{'─' * card_inner}┘{RESET}"

                card_blocks.append([c_top, c_l1, c_l2, c_l3, c_bot])

                card_x1 = left_margin + sidebar_w + 4 + col_offset * (card_w + 2)
                card_x2 = card_x1 + card_w - 1
                card_y1 = top_margin + len(lines) + len(right_lines) + 1
                card_y2 = card_y1 + 4
                click_map["cards"].append((card_x1, card_x2, card_y1, card_y2, abs_m_idx))

            for line_i in range(5):
                left_c = card_blocks[0][line_i]
                right_c = card_blocks[1][line_i] if len(card_blocks) > 1 else (" " * card_w)
                right_lines.append(f"  {left_c}  {right_c}")

            right_lines.append("")

    while len(right_lines) < body_h:
        right_lines.append(" " * main_w)

    for i in range(body_h):
        s_part = pad_right(side_lines[i], sidebar_w)
        r_part = pad_right(right_lines[i], main_w)
        lines.append(f"{C_BORDER}│{RESET}{s_part}{C_BORDER}│{RESET}{r_part}{C_BORDER}│{RESET}")

    lines.append(f"{C_BORDER}├{'─' * sidebar_w}┴{'─' * main_w}┤{RESET}")

    if search_mode:
        footer_left = f" {C_RED_BRIGHT}BUSCAR (/): {C_WHITE}{search_query}█{RESET}"
    elif modules:
        sel_m = modules[mod_idx]
        footer_left = f" {C_RED}▸ {C_WHITE}{sel_m['code']} {sel_m['title']} {C_GRAY_MID}— {C_GRAY_LIGHT}{sel_m['desc']}{RESET}"
    else:
        footer_left = f" {C_GRAY_MID}Nenhum módulo selecionado{RESET}"

    footer_right = f"{C_GRAY_MID}nyxtools@local{C_RED}:~{RESET} "
    f_space = max(1, win_w - 2 - vlen(footer_left) - vlen(footer_right))
    lines.append(f"{C_BORDER}│{RESET}{footer_left}{' ' * f_space}{footer_right}{C_BORDER}│{RESET}")
    lines.append(f"{C_BORDER}└{'─' * (win_w - 2)}┘{RESET}")

    pad_x = " " * left_margin
    frame = [""] * top_margin + [pad_x + l for l in lines]
    while len(frame) < rows:
        frame.append("")

    sys.stdout.write(HOME + "\n".join(frame[:rows]))
    sys.stdout.flush()
    return click_map


# ==============================================================================
# EXECUÇÃO DAS FERRAMENTAS + EXPORTAÇÃO
# ==============================================================================

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

INPUT_PROMPTS = {
    "portscan": "Alvo (IP ou domínio, ex: scanme.nmap.org ou 127.0.0.1)",
    "ping": "Host ou IP para Ping (ex: 1.1.1.1)",
    "subnet": "Bloco CIDR IPv4 (ex: 192.168.10.0/24)",
    "headers": "URL ou Domínio (ex: https://github.com)",
    "sslinfo": "Domínio para inspecionar SSL (ex: google.com)",
    "banner": "Host:Porta (ex: scanme.nmap.org:22 ou example.com:80)",
    "dns": "Domínio ou IP para consulta DNS (ex: cloudflare.com)",
    "geoip": "Endereço IPv4/IPv6 (ex: 8.8.8.8)",
    "rdap": "Domínio para consulta RDAP/WHOIS (ex: registro.br ou openai.com)",
    "subdomains": "Domínio raiz (ex: nasa.gov)",
    "brasilapi": "CNPJ (14 dígitos) ou CEP (8 dígitos)",
    "hash": "Texto para calcular digests",
    "codec": "Texto para codificar/decodificar",
}


def fetch_json(url: str, timeout: float = 6.0):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NyxTools-OSINT/3.4", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="ignore"))


def prompt_inline(prompt_label: str, left_pad: str) -> str:
    sys.stdout.write(f"\n{left_pad}  {C_RED}┌──({C_WHITE}nyxtools{C_RED})-[{C_GRAY_LIGHT}{prompt_label}{C_RED}]\n")
    sys.stdout.write(f"{left_pad}  {C_RED}└─> {C_WHITE}{SHOW_CURSOR}")
    sys.stdout.flush()
    try:
        val = input().strip()
    except (EOFError, KeyboardInterrupt):
        val = ""
    finally:
        sys.stdout.write(HIDE_CURSOR)
        sys.stdout.flush()
    return val


def execute_module_view(mod: dict, restore_raw_cb=None, disable_raw_cb=None) -> None:
    play_sfx([(880, 22)])
    cols, rows = term_size()
    win_w = min(cols - 2, 120)
    win_h = min(rows - 2, 31)
    left_margin = max(0, (cols - win_w) // 2)
    top_margin = max(0, (rows - win_h) // 2)
    pad_x = " " * left_margin
    max_line_w = win_w - 6

    def render_exec_box(output_lines: list[str], footer_hint: str, export_banner: str = "") -> None:
        box = [f"{C_BORDER}┌{'─' * (win_w - 2)}┐{RESET}"]
        hdr = f" {C_RED}◈ {C_WHITE}NYXTOOLS {C_RED}// {C_WHITE}{mod['title']} {C_GRAY_MID}[{mod['tag']}]{RESET}"
        box.append(f"{C_BORDER}│{RESET}{pad_right(hdr, win_w - 2)}{C_BORDER}│{RESET}")
        box.append(f"{C_BORDER}├{'─' * (win_w - 2)}┤{RESET}")

        inner_h = win_h - 6
        content = [
            f"  {C_GRAY_LIGHT}{mod['desc']}{RESET}",
            f"  {C_GRAY_DARK}{'─' * (win_w - 6)}{RESET}",
            "",
        ] + [f"  {truncate_ansi(line, max_line_w)}" for line in output_lines]

        if export_banner:
            while len(content) < inner_h - 2:
                content.append("")
            content.append(f"  {truncate_ansi(export_banner, max_line_w)}")
        else:
            while len(content) < inner_h:
                content.append("")

        for line in content[:inner_h]:
            box.append(f"{C_BORDER}│{RESET}{pad_right(line, win_w - 2)}{C_BORDER}│{RESET}")

        box.append(f"{C_BORDER}├{'─' * (win_w - 2)}┤{RESET}")
        ftr = f" {footer_hint}"
        box.append(f"{C_BORDER}│{RESET}{pad_right(ftr, win_w - 2)}{C_BORDER}│{RESET}")
        box.append(f"{C_BORDER}└{'─' * (win_w - 2)}┘{RESET}")

        frame = [""] * top_margin + [pad_x + l for l in box]
        while len(frame) < rows:
            frame.append("")
        sys.stdout.write(HOME + "\n".join(frame[:rows]))
        sys.stdout.flush()

    fn = mod["fn"]
    target = ""
    results = []

    if fn in INPUT_PROMPTS:
        render_exec_box(
            [f"{C_RED}▸ {C_WHITE}Aguardando entrada do operador...{RESET}"],
            f"{C_GRAY_LIGHT}Preencha o parâmetro abaixo e pressione Enter{RESET}",
        )
        sys.stdout.write(f"\033[{top_margin + 8};1H")
        if disable_raw_cb:
            disable_raw_cb()
        target = prompt_inline(INPUT_PROMPTS[fn], pad_x)
        if restore_raw_cb:
            restore_raw_cb()

        if not target:
            results = [f"{C_RED}[!] {C_GRAY_LIGHT}Operação cancelada.{RESET}"]
        else:
            render_exec_box(
                [f"{C_RED}⟳ {C_WHITE}Executando {mod['title']} em '{target}'...{RESET}"],
                f"{C_GRAY_LIGHT}Aguarde...{RESET}",
            )
            try:
                if fn == "portscan":
                    host = target.replace("https://", "").replace("http://", "").split("/")[0]
                    resolved_ip = socket.gethostbyname(host)
                    open_ports = []

                    def check_port(port: int):
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                            s.settimeout(0.45)
                            if s.connect_ex((resolved_ip, port)) == 0:
                                return port
                        return None

                    with ThreadPoolExecutor(max_workers=22) as ex:
                        futures = [ex.submit(check_port, p) for p in COMMON_SERVICES]
                        for fut in as_completed(futures):
                            res = fut.result()
                            if res is not None:
                                open_ports.append(res)

                    open_ports.sort()
                    results = [
                        f"{C_RED}[ALVO] {C_WHITE}{host} {C_GRAY_MID}({resolved_ip}){RESET}  {C_GRAY_LIGHT}| Portas testadas: {len(COMMON_SERVICES)}{RESET}",
                        "",
                    ]
                    if open_ports:
                        for p in open_ports:
                            svc = COMMON_SERVICES.get(p, "Desconhecido")
                            results.append(f"  {C_RED}● {C_WHITE}{p:<6}/TCP   {C_RED}──>  {C_SOFT_WHITE}{svc:<14} {C_WHITE}[ ABERTA ]{RESET}")
                    else:
                        results.append(f"  {C_GRAY_LIGHT}Nenhuma porta TCP padrão respondeu ao SYN/Connect.{RESET}")

                elif fn == "ping":
                    param = "-n" if os.name == "nt" else "-c"
                    proc = subprocess.run(["ping", param, "3", target], capture_output=True, text=True, timeout=7)
                    lines_out = [l.strip() for l in proc.stdout.splitlines() if l.strip()][:12]
                    results = [f"{C_SOFT_WHITE}{l}{RESET}" for l in lines_out] or [f"{C_RED}[!] Sem resposta.{RESET}"]

                elif fn == "subnet":
                    net = ipaddress.ip_network(target, strict=False)
                    hosts = list(net.hosts())
                    first_h = str(hosts[0]) if hosts else str(net.network_address)
                    last_h = str(hosts[-1]) if hosts else str(net.broadcast_address)
                    results = [
                        f"{C_RED}[REDE CIDR]      {C_WHITE}{net.with_prefixlen}{RESET}",
                        f"{C_RED}[MÁSCARA]        {C_SOFT_WHITE}{net.netmask}  {C_GRAY_MID}(Wildcard: {net.hostmask}){RESET}",
                        f"{C_RED}[ENDEREÇO REDE]  {C_SOFT_WHITE}{net.network_address}{RESET}",
                        f"{C_RED}[BROADCAST]      {C_SOFT_WHITE}{net.broadcast_address}{RESET}",
                        f"{C_RED}[FAIXA ÚTIL]     {C_WHITE}{first_h} {C_RED}──> {C_WHITE}{last_h}{RESET}",
                        f"{C_RED}[TOTAL HOSTS]    {C_WHITE}{max(0, net.num_addresses - 2):,}{RESET}",
                    ]

                elif fn == "headers":
                    url = target if target.startswith(("http://", "https://")) else f"https://{target}"
                    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 NyxTools"})
                    with urllib.request.urlopen(req, timeout=6) as resp:
                        hdrs = dict(resp.headers.items())
                        sec_headers = [
                            "Strict-Transport-Security",
                            "Content-Security-Policy",
                            "X-Frame-Options",
                            "X-Content-Type-Options",
                            "Referrer-Policy",
                        ]
                        results = [
                            f"{C_RED}[URL]    {C_WHITE}{resp.geturl()}  {C_RED}[HTTP {resp.status}]{RESET}",
                            f"{C_RED}[SERVER] {C_SOFT_WHITE}{hdrs.get('Server', 'Oculto / Não informado')}{RESET}",
                            "",
                            f"{C_WHITE}AUDITORIA DE CABEÇALHOS DE SEGURANÇA:{RESET}",
                        ]
                        for sh in sec_headers:
                            present = any(k.lower() == sh.lower() for k in hdrs)
                            badge = f"{C_WHITE}[ PRESENTE ]{RESET}" if present else f"{C_RED}[ AUSENTE  ]{RESET}"
                            results.append(f"  {badge} {C_GRAY_LIGHT}{sh}{RESET}")

                elif fn == "sslinfo":
                    host = target.replace("https://", "").replace("http://", "").split("/")[0]
                    ctx = ssl.create_default_context()
                    with socket.create_connection((host, 443), timeout=5) as sock:
                        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                            cert = ssock.getpeercert()
                            cipher = ssock.cipher()
                            subject = dict(x[0] for x in cert.get("subject", []))
                            issuer = dict(x[0] for x in cert.get("issuer", []))
                            not_after = cert.get("notAfter", "")
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_left = (exp_dt - datetime.utcnow()).days
                            results = [
                                f"{C_RED}[DOMÍNIO CN]  {C_WHITE}{subject.get('commonName', host)}{RESET}",
                                f"{C_RED}[EMISSOR]     {C_SOFT_WHITE}{issuer.get('organizationName', 'N/A')} ({issuer.get('commonName', '')}){RESET}",
                                f"{C_RED}[PROTOCOLO]   {C_WHITE}{ssock.version()} {C_GRAY_MID}| Cipher: {cipher[0] if cipher else 'N/A'}{RESET}",
                                f"{C_RED}[EXPIRA EM]   {C_SOFT_WHITE}{not_after} {C_RED}({days_left} dias restantes){RESET}",
                            ]

                elif fn == "banner":
                    if ":" in target:
                        host, p_str = target.rsplit(":", 1)
                        port = int(p_str)
                    else:
                        host, port = target, 80
                    with socket.create_connection((host, port), timeout=3.0) as s:
                        s.settimeout(2.0)
                        if port in (80, 8080):
                            s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                        raw = s.recv(512).decode("utf-8", errors="ignore")
                    lines_b = [l.strip() for l in raw.splitlines() if l.strip()][:10]
                    results = [f"{C_RED}[BANNER {host}:{port}]{RESET}", ""] + [f"  {C_SOFT_WHITE}{l}{RESET}" for l in lines_b]

                elif fn == "dns":
                    try:
                        ipaddress.ip_address(target)
                        rev, _, _ = socket.gethostbyaddr(target)
                        results = [f"{C_RED}[PTR REVERSO] {C_WHITE}{target} {C_RED}──> {C_WHITE}{rev}{RESET}"]
                    except ValueError:
                        infos = socket.getaddrinfo(target, None)
                        ips = sorted({item[4][0] for item in infos})
                        results = [f"{C_RED}[DOMÍNIO] {C_WHITE}{target}{RESET}", ""]
                        for ip in ips[:10]:
                            proto = "IPv6" if ":" in ip else "IPv4"
                            results.append(f"  {C_RED}● {C_GRAY_LIGHT}[{proto}] {C_WHITE}{ip}{RESET}")

                elif fn == "geoip":
                    ip_clean = socket.gethostbyname(target)
                    data = fetch_json(f"http://ip-api.com/json/{ip_clean}?fields=status,message,country,regionName,city,isp,org,as,lat,lon,query")
                    if data.get("status") == "success":
                        results = [
                            f"{C_RED}[IP CONSULTADO] {C_WHITE}{data.get('query')}{RESET}",
                            f"{C_RED}[LOCALIZAÇÃO]   {C_SOFT_WHITE}{data.get('city')}, {data.get('regionName')} - {data.get('country')}{RESET}",
                            f"{C_RED}[PROVEDOR ISP]  {C_SOFT_WHITE}{data.get('isp')}{RESET}",
                            f"{C_RED}[ORGANIZAÇÃO]   {C_SOFT_WHITE}{data.get('org')}{RESET}",
                            f"{C_RED}[ASN]           {C_WHITE}{data.get('as')}{RESET}",
                            f"{C_RED}[COORDENADAS]   {C_GRAY_LIGHT}Lat {data.get('lat')} / Lon {data.get('lon')}{RESET}",
                        ]
                    else:
                        results = [f"{C_RED}[!] Não foi possível localizar: {data.get('message', 'IP reservado')}{RESET}"]

                elif fn == "rdap":
                    dom = target.lower().replace("https://", "").replace("http://", "").split("/")[0]
                    rdap_url = f"https://rdap.registro.br/domain/{dom}" if dom.endswith(".br") else f"https://rdap.org/domain/{dom}"
                    data = fetch_json(rdap_url, timeout=7.0)
                    status_list = ", ".join(data.get("status", ["N/A"]))
                    events = {ev.get("eventAction"): ev.get("eventDate", "")[:10] for ev in data.get("events", [])}
                    ns_list = [ns.get("ldhName", "") for ns in data.get("nameservers", [])][:4]
                    results = [
                        f"{C_RED}[DOMÍNIO RDAP]  {C_WHITE}{data.get('ldhName', dom)}{RESET}",
                        f"{C_RED}[HANDLE]        {C_SOFT_WHITE}{data.get('handle', 'N/A')}{RESET}",
                        f"{C_RED}[STATUS]        {C_SOFT_WHITE}{status_list}{RESET}",
                        f"{C_RED}[REGISTRADO EM] {C_WHITE}{events.get('registration', 'N/A')}  {C_GRAY_MID}| Expira: {events.get('expiration', 'N/A')}{RESET}",
                        f"{C_RED}[NAMESERVERS]   {C_SOFT_WHITE}{', '.join(ns_list) if ns_list else 'N/A'}{RESET}",
                    ]

                elif fn == "subdomains":
                    dom = target.lower().replace("https://", "").replace("http://", "").split("/")[0]
                    q = urllib.parse.quote(f"%.{dom}")
                    entries = fetch_json(f"https://crt.sh/?q={q}&output=json", timeout=9.0)
                    subs = set()
                    for item in entries:
                        for name in item.get("name_value", "").splitlines():
                            clean = name.strip().lower().lstrip("*.")
                            if clean.endswith(dom) and clean != dom:
                                subs.add(clean)
                    sorted_subs = sorted(subs)
                    results = [
                        f"{C_RED}[DOMÍNIO ALVO] {C_WHITE}{dom}  {C_RED}| Encontrados: {C_WHITE}{len(sorted_subs)} subdomínios únicos{RESET}",
                        "",
                    ]
                    for s in sorted_subs[:11]:
                        results.append(f"  {C_RED}▸ {C_SOFT_WHITE}{s}{RESET}")
                    if len(sorted_subs) > 11:
                        results.append(f"  {C_GRAY_MID}... e mais {len(sorted_subs) - 11} registros (salve o relatório para lista completa).{RESET}")

                elif fn == "brasilapi":
                    digits = re.sub(r"\D", "", target)
                    if len(digits) == 8:
                        d = fetch_json(f"https://brasilapi.com.br/api/cep/v2/{digits}")
                        results = [
                            f"{C_RED}[CEP]        {C_WHITE}{d.get('cep')}{RESET}",
                            f"{C_RED}[LOGRADOURO] {C_SOFT_WHITE}{d.get('street', 'N/A')}{RESET}",
                            f"{C_RED}[BAIRRO]     {C_SOFT_WHITE}{d.get('neighborhood', 'N/A')}{RESET}",
                            f"{C_RED}[CIDADE/UF]  {C_WHITE}{d.get('city')} - {d.get('state')}{RESET}",
                        ]
                    elif len(digits) == 14:
                        d = fetch_json(f"https://brasilapi.com.br/api/cnpj/v1/{digits}")
                        results = [
                            f"{C_RED}[RAZÃO SOCIAL]  {C_WHITE}{d.get('razao_social')}{RESET}",
                            f"{C_RED}[NOME FANTASIA] {C_SOFT_WHITE}{d.get('nome_fantasia') or 'N/A'}{RESET}",
                            f"{C_RED}[SITUAÇÃO]      {C_WHITE}{d.get('descricao_situacao_cadastral')} {C_GRAY_MID}(Início: {d.get('data_inicio_atividade')}){RESET}",
                            f"{C_RED}[ATIVIDADE]     {C_SOFT_WHITE}{d.get('cnae_fiscal_descricao')}{RESET}",
                            f"{C_RED}[MUNICÍPIO/UF]  {C_SOFT_WHITE}{d.get('municipio')} - {d.get('uf')} | Tel: {d.get('ddd_telefone_1') or 'N/A'}{RESET}",
                        ]
                    else:
                        results = [f"{C_RED}[!] Informe 8 dígitos para CEP ou 14 dígitos para CNPJ.{RESET}"]

                elif fn == "hash":
                    raw = target.encode("utf-8")
                    results = [
                        f"{C_RED}[INPUT]   {C_WHITE}{target}{RESET}",
                        "",
                        f"{C_RED}[MD5]     {C_SOFT_WHITE}{hashlib.md5(raw).hexdigest()}{RESET}",
                        f"{C_RED}[SHA-1]   {C_SOFT_WHITE}{hashlib.sha1(raw).hexdigest()}{RESET}",
                        f"{C_RED}[SHA-256] {C_WHITE}{hashlib.sha256(raw).hexdigest()}{RESET}",
                        f"{C_RED}[SHA-512] {C_GRAY_LIGHT}{hashlib.sha512(raw).hexdigest()[:64]}...{RESET}",
                    ]

                elif fn == "codec":
                    b64_enc = base64.b64encode(target.encode("utf-8")).decode("ascii")
                    hex_enc = target.encode("utf-8").hex()
                    url_enc = urllib.parse.quote(target)
                    try:
                        b64_dec = base64.b64decode(target).decode("utf-8")
                    except Exception:
                        b64_dec = "(entrada não é Base64 válido)"
                    results = [
                        f"{C_RED}[BASE64 ENC] {C_WHITE}{b64_enc}{RESET}",
                        f"{C_RED}[HEX ENC]    {C_SOFT_WHITE}{hex_enc}{RESET}",
                        f"{C_RED}[URL ENC]    {C_SOFT_WHITE}{url_enc}{RESET}",
                        "",
                        f"{C_RED}[BASE64 DEC] {C_GRAY_LIGHT}{b64_dec}{RESET}",
                    ]

            except Exception as e:
                results = [f"{C_RED}[ERRO DE EXECUÇÃO] {C_GRAY_LIGHT}{e}{RESET}"]

    elif fn == "myip":
        host = socket.gethostname()
        try:
            local_ip = socket.gethostbyname(host)
        except Exception:
            local_ip = "127.0.0.1"
        try:
            pub = fetch_json("https://api.ipify.org?format=json", timeout=3.5).get("ip", "Indisponível")
        except Exception:
            pub = "Offline / Bloqueado"
        results = [
            f"{C_RED}[HOSTNAME]    {C_WHITE}{host}{RESET}",
            f"{C_RED}[IP LOCAL]    {C_SOFT_WHITE}{local_ip}{RESET}",
            f"{C_RED}[IP PÚBLICO]  {C_WHITE}{pub}{RESET}",
        ]

    elif fn == "keygen":
        results = [
            f"{C_RED}[TOKEN 128-BIT] {C_WHITE}{secrets.token_hex(16)}{RESET}",
            f"{C_RED}[TOKEN 256-BIT] {C_SOFT_WHITE}{secrets.token_hex(32)}{RESET}",
            f"{C_RED}[URL-SAFE KEY]  {C_GRAY_LIGHT}{secrets.token_urlsafe(32)}{RESET}",
        ]

    elif fn == "sysinfo":
        results = [
            f"{C_RED}[SISTEMA OS]  {C_WHITE}{platform.system()} {platform.release()} ({platform.version()[:32]}){RESET}",
            f"{C_RED}[ARQUITETURA] {C_SOFT_WHITE}{platform.machine()}  | Núcleos lógicos: {os.cpu_count()}{RESET}",
            f"{C_RED}[PROCESSADOR] {C_SOFT_WHITE}{platform.processor() or 'N/A'}{RESET}",
            f"{C_RED}[RUNTIME]     {C_WHITE}Python {platform.python_version()}{RESET}",
        ]

    export_status = ""
    footer_actions = (
        f"{C_GRAY_MID}[{C_WHITE}S{C_GRAY_MID}/{C_WHITE}T{C_GRAY_MID}] Exportar .TXT  "
        f"[{C_WHITE}J{C_GRAY_MID}] Exportar .JSON  "
        f"[{C_WHITE}Enter{C_GRAY_MID}/{C_WHITE}Q{C_GRAY_MID}] Voltar ao Painel{RESET}"
    )

    while True:
        render_exec_box(results, footer_actions, export_status)
        ev = read_event(0.05)
        if ev is None:
            continue

        if ev[0] == "MOUSE":
            break

        if ev[0] == "KEY":
            k = ev[1].lower()
            if k in ("s", "t"):
                try:
                    saved_path = save_report(mod, target, results, "txt")
                    play_sfx([(980, 35)])
                    export_status = f"{BG_RED_DARK}{C_WHITE} [✔] RELATÓRIO TXT SALVO: reports/{saved_path.name} {RESET}"
                except Exception as err:
                    export_status = f"{C_RED}[!] Erro ao salvar TXT: {err}{RESET}"
            elif k == "j":
                try:
                    saved_path = save_report(mod, target, results, "json")
                    play_sfx([(980, 35)])
                    export_status = f"{BG_RED_DARK}{C_WHITE} [✔] RELATÓRIO JSON SALVO: reports/{saved_path.name} {RESET}"
                except Exception as err:
                    export_status = f"{C_RED}[!] Erro ao salvar JSON: {err}{RESET}"
            elif ev[1] in ("ENTER", "ESC") or k in ("q", " "):
                break


# ==============================================================================
# LOOP PRINCIPAL (SUPORTE COMPLETO A TECLADO 60%: WASD + 1-6 + Q)
# ==============================================================================

def main() -> None:
    old_term = None
    if os.name != "nt":
        fd = sys.stdin.fileno()
        old_term = termios.tcgetattr(fd)

    def enable_raw():
        if os.name != "nt":
            tty.setcbreak(sys.stdin.fileno())

    def disable_raw():
        if os.name != "nt" and old_term is not None:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_term)

    sys.stdout.write(ALT_ON + HIDE_CURSOR + MOUSE_ON + CLEAR)
    sys.stdout.flush()
    set_title("NyxTools")
    enable_raw()

    try:
        act1_digital_rain(duration=2.3)
        act2_surveillance_eye()
        act3_boot_screen()

        cat_idx = 0
        mod_idx = 0
        search_query = ""
        search_mode = False

        while True:
            click_map = draw_dashboard(cat_idx, mod_idx, search_query, search_mode)
            ev = read_event(0.05)
            if ev is None:
                continue

            if search_query:
                seen = set()
                current_mods = []
                for c in CATEGORIES[1:]:
                    for m in c["modules"]:
                        if m["title"] not in seen and (
                            search_query.lower() in m["title"].lower()
                            or search_query.lower() in m["desc"].lower()
                            or search_query.lower() in m["tag"].lower()
                        ):
                            seen.add(m["title"])
                            current_mods.append(m)
            else:
                current_mods = CATEGORIES[cat_idx]["modules"]

            if ev[0] == "MOUSE":
                _, mx, my = ev
                for x1, x2, y, c_i in click_map["cats"]:
                    if x1 <= mx <= x2 and my == y:
                        cat_idx = c_i
                        mod_idx = 0
                        search_query = ""
                        search_mode = False
                        break
                for x1, x2, y1, y2, m_i in click_map["cards"]:
                    if x1 <= mx <= x2 and y1 <= my <= y2 and m_i < len(current_mods):
                        mod_idx = m_i
                        draw_dashboard(cat_idx, mod_idx, search_query, search_mode)
                        execute_module_view(current_mods[mod_idx], enable_raw, disable_raw)
                        break

            elif ev[0] == "KEY":
                key = ev[1]
                k_low = key.lower() if len(key) == 1 else ""

                if search_mode:
                    if key in ("ESC", "ENTER"):
                        search_mode = False
                    elif key == "BACKSPACE":
                        search_query = search_query[:-1]
                        mod_idx = 0
                    elif len(key) == 1 and key.isprintable():
                        search_query += key
                        mod_idx = 0
                    continue

                # Sair com ESC ou Q (ideal para teclado 60%)
                if key == "ESC" or k_low == "q":
                    if search_query:
                        search_query = ""
                        mod_idx = 0
                    else:
                        break
                # Atalho numérico 1..6 para trocar de categoria instantaneamente
                elif k_low in ("1", "2", "3", "4", "5", "6"):
                    target_cat = int(k_low) - 1
                    if target_cat < len(CATEGORIES):
                        cat_idx = target_cat
                        mod_idx = 0
                        search_query = ""
                elif key == "/":
                    search_mode = True
                    search_query = ""
                    mod_idx = 0
                # Cima: Seta Cima ou W
                elif key == "UP" or k_low == "w":
                    if mod_idx >= 2:
                        mod_idx -= 2
                    else:
                        cat_idx = (cat_idx - 1) % len(CATEGORIES)
                        mod_idx = 0
                # Baixo: Seta Baixo ou S
                elif key == "DOWN" or k_low == "s":
                    if mod_idx + 2 < len(current_mods):
                        mod_idx += 2
                    else:
                        cat_idx = (cat_idx + 1) % len(CATEGORIES)
                        mod_idx = 0
                # Esquerda: Seta Esquerda ou A
                elif key == "LEFT" or k_low == "a":
                    if mod_idx % 2 == 1:
                        mod_idx -= 1
                    else:
                        cat_idx = (cat_idx - 1) % len(CATEGORIES)
                        mod_idx = 0
                # Direita: Seta Direita ou D
                elif key == "RIGHT" or k_low == "d":
                    if mod_idx % 2 == 0 and mod_idx + 1 < len(current_mods):
                        mod_idx += 1
                elif key == "TAB":
                    cat_idx = (cat_idx + 1) % len(CATEGORIES)
                    mod_idx = 0
                elif key in ("ENTER", " ") and current_mods:
                    execute_module_view(current_mods[mod_idx], enable_raw, disable_raw)

    finally:
        disable_raw()
        sys.stdout.write(RESET + MOUSE_OFF + SHOW_CURSOR + ALT_OFF)
        sys.stdout.flush()


if __name__ == "__main__":
    main()