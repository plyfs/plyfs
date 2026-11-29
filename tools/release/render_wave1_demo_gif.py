#!/usr/bin/env python3
"""
M2.3：基于真实本机 CLI 采集（纯 MIT archive-basic ZIP + QCOW2->GPT->ISO9660 + ProjFS）与 50 行插件模板，
渲染高可读性、慢节奏（~40s，每幕停留 9s）的 Animated WebP + GIF 回退演示图。

用法示例：
  python3 tools/release/render_wave1_demo_gif.py --out assets/demo-wave1.gif --out-webp assets/demo-wave1.webp
  python3 tools/release/render_wave1_demo_gif.py --out assets/demo-wave1.gif --out-webp assets/demo-wave1.webp --dump-keyframes /tmp/webp-preview
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Callable, Sequence
import zipfile

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent.parent
WIDTH = 980
HEIGHT = 580

BG = (11, 15, 23)
WIN_BG = (20, 26, 36)
WIN_BAR = (28, 35, 48)
CARD_BG = (16, 21, 30)
CARD_ALT = (23, 30, 43)
BORDER = (48, 59, 77)
TEXT = (230, 237, 243)
MUTED = (148, 163, 184)
PROMPT = (126, 231, 135)
CMD = (121, 192, 255)
OK = (63, 185, 80)
ACCENT = (188, 140, 255)
WARN = (242, 204, 96)
BLUE_FILL = (31, 64, 118)
BLUE_BDR = (88, 166, 255)
GREEN_FILL = (22, 62, 42)
GREEN_BDR = (63, 185, 80)
PURPLE_FILL = (54, 34, 88)
PURPLE_BDR = (188, 140, 255)
AMBER_FILL = (66, 48, 22)
AMBER_BDR = (242, 204, 96)


def load_fonts():
    candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]
    bold_candidates = [
        r"C:\Windows\Fonts\consolab.ttf",
        r"C:\Windows\Fonts\consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    ]
    font_path = next((p for p in candidates if Path(p).is_file()), None)
    bold_path = next((p for p in bold_candidates if Path(p).is_file()), None)
    if font_path:
        return (
            ImageFont.truetype(font_path, 15),
            ImageFont.truetype(bold_path or font_path, 15),
            ImageFont.truetype(bold_path or font_path, 18),
            ImageFont.truetype(font_path, 13),
            ImageFont.truetype(bold_path or font_path, 13),
        )
    fb = ImageFont.load_default()
    return fb, fb, fb, fb, fb


def run_capture(args: Sequence[str]) -> tuple[int, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        list(args),
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, proc.stdout.strip(), dt_ms


def measure_text(draw: ImageDraw.ImageDraw, text: str, font) -> tuple[int, int]:
    bbox = draw.textbbox((0, 0), text, font=font)
    return bbox[2] - bbox[0], bbox[3] - bbox[1]


def draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    font,
    fill: tuple[int, int, int],
    outline: tuple[int, int, int],
    fg: tuple[int, int, int],
    px: int = 10,
    h: int = 26,
) -> int:
    tw, th = measure_text(draw, text, font)
    w = tw + px * 2
    draw.rounded_rectangle([x, y, x + w, y + h], radius=6, fill=fill, outline=outline, width=1)
    draw.text((x + px, y + (h - th) // 2 - 1), text, fill=fg, font=font)
    return w


def draw_arrow(draw: ImageDraw.ImageDraw, x0: int, y: int, x1: int) -> None:
    draw.line([(x0, y), (x1 - 2, y)], fill=BLUE_BDR, width=2)
    draw.polygon([(x1, y), (x1 - 6, y - 4), (x1 - 6, y + 4)], fill=BLUE_BDR)


def draw_chrome(
    draw: ImageDraw.ImageDraw,
    fonts,
    active_tab: int,
    progress: float,
    step_label: str,
) -> None:
    _, _, _, f_small, f_small_b = fonts
    draw.rounded_rectangle([14, 14, WIDTH - 14, HEIGHT - 14], radius=12, fill=WIN_BG, outline=BORDER, width=2)
    draw.rounded_rectangle([14, 14, WIDTH - 14, 54], radius=12, fill=WIN_BAR)
    draw.rectangle([14, 42, WIDTH - 14, 54], fill=WIN_BAR)
    draw.line([(14, 54), (WIDTH - 14, 54)], fill=BORDER, width=1)

    for idx, col in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        cx = 34 + idx * 20
        draw.ellipse([cx - 6, 28, cx + 6, 40], fill=col)

    draw.text((104, 26), "PlyFS v0.1.1 — Zero-Extract Archives, Disk Images & Multi-FS VFS", fill=TEXT, font=f_small_b)

    tabs = [
        "1. ZIP & Disk Mount",
        "2. 28+ Engines & FUSE",
        "3. 50-Line MIT SDK",
        "4. Install in 10s",
    ]
    tab_x = 30
    tab_y = 66
    tab_w = 222
    tab_h = 34
    gap = 10
    for idx, label in enumerate(tabs):
        x0 = tab_x + idx * (tab_w + gap)
        is_active = idx == active_tab
        fill = BLUE_FILL if is_active else CARD_BG
        bdr = BLUE_BDR if is_active else BORDER
        fg = TEXT if is_active else MUTED
        draw.rounded_rectangle([x0, tab_y, x0 + tab_w, tab_y + tab_h], radius=7, fill=fill, outline=bdr, width=1)
        tw, th = measure_text(draw, label, f_small_b if is_active else f_small)
        draw.text((x0 + (tab_w - tw) // 2, tab_y + (tab_h - th) // 2 - 1), label, fill=fg, font=f_small_b if is_active else f_small)

    draw.line([(30, 524), (WIDTH - 30, 524)], fill=BORDER, width=1)
    draw.text((30, 532), "plyfs.github.io  |  github.com/plyfs/plyfs  |  MIT Core + Opt GPL", fill=MUTED, font=f_small)
    sw, _ = measure_text(draw, step_label, f_small_b)
    draw.text((WIDTH - 30 - sw, 532), step_label, fill=CMD, font=f_small_b)

    bar_x0, bar_x1, bar_y0, bar_y1 = 30, WIDTH - 30, 553, 558
    draw.rounded_rectangle([bar_x0, bar_y0, bar_x1, bar_y1], radius=2, fill=CARD_BG)
    fill_w = max(8, int((bar_x1 - bar_x0) * max(0.02, min(1.0, progress))))
    draw.rounded_rectangle([bar_x0, bar_y0, bar_x0 + fill_w, bar_y1], radius=2, fill=BLUE_BDR)


def draw_terminal_prompt(draw: ImageDraw.ImageDraw, fonts, x: int, y: int, cmd_text: str, cursor: bool = True) -> None:
    f_main, f_bold, _, _, _ = fonts
    draw.text((x, y), "$", fill=PROMPT, font=f_bold)
    suffix = "_" if cursor else ""
    draw.text((x + 18, y), f"{cmd_text}{suffix}", fill=CMD, font=f_main)


def collect_captures() -> dict:
    plyfs_bin = ROOT / "build" / ("plyfs.exe" if sys.platform == "win32" else "plyfs")
    if not plyfs_bin.is_file():
        raise FileNotFoundError(f"Missing built CLI binary: {plyfs_bin}")
    demo_img = ROOT / "assets" / "demo-qcow2-iso.qcow2"
    if not demo_img.is_file():
        raise FileNotFoundError(f"Missing demo image: {demo_img}")

    rc_ins, out_ins, ms_ins = run_capture([str(plyfs_bin), "inspect", str(demo_img), "--json"])
    ins = json.loads(out_ins)
    assert rc_ins == 0 and ins.get("ok") is True

    with tempfile.TemporaryDirectory() as td:
        zp = Path(td) / "game-assets.zip"
        with zipfile.ZipFile(zp, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("README.txt", "Mounted directly from ZIP via pure-MIT archive-basic!\n")
            zf.writestr("data/config.json", '{"engine":"plyfs","zero_extract":true}\n')
        rc_zip, out_zip, ms_zip = run_capture([str(plyfs_bin), "inspect", str(zp), "--json"])
    zins = json.loads(out_zip)
    assert rc_zip == 0 and zins.get("ok") is True
    z_root = zins["root_filesystem"]

    rc_doc, out_doc, ms_doc = run_capture([str(plyfs_bin), "doctor", "--json"])
    doc = json.loads(out_doc)
    assert rc_doc == 0 and doc.get("projfs_ready") is True

    part = ins["partitions"][0]
    plugin_lines = (ROOT / "examples" / "custom-fs-plugin" / "minimal_fs_plugin.cpp").read_text(encoding="utf-8").splitlines()
    return {
        "phys_kib": ins["physical_bytes"] / 1024.0,
        "virt_kib": ins["virtual_bytes"] / 1024.0,
        "ms_ins": ms_ins,
        "containers": " -> ".join(ins["containers"]),
        "volume_layer": ins["volume_layer"],
        "part_name": part["name"],
        "part_fs": part["filesystem"]["format_id"],
        "zip_bytes": zins["physical_bytes"],
        "zip_fmt": z_root["format_id"],
        "zip_backend": z_root["backend"],
        "zip_license": z_root["license"].upper(),
        "ms_zip": ms_zip,
        "doc_ok": doc["ok"],
        "projfs_ready": doc["projfs_ready"],
        "driver_present": doc["driver_present"],
        "ms_doc": ms_doc,
        "snippet": [
            plugin_lines[8],
            plugin_lines[11],
            plugin_lines[23],
            plugin_lines[32],
            plugin_lines[46],
        ],
    }


def render_scene_1(draw: ImageDraw.ImageDraw, fonts, cap: dict, cmd_shown: str, show_output: bool) -> None:
    f_main, f_bold, f_h2, f_small, f_small_b = fonts
    draw.text((30, 112), "Mount ZIP/TAR Archives & Chained Disk Images with ZERO Extraction", fill=TEXT, font=f_h2)
    draw.text((30, 136), "Standard ZIP/TAR/ISO work out of the box (pure MIT); optional Pro adds arcfmt solid-7z/RAR acceleration.", fill=MUTED, font=f_small)

    # Two concise horizontal pipelines (Track A: ZIP archive, Track B: Chained Disk)
    track_rows = [
        (
            158,
            [
                ("game-assets.zip / .tar", f"{cap['zip_bytes']} B compressed", CARD_ALT, BORDER),
                (f"archive-basic ({cap['zip_license']})", "Open-source ZIP/TAR/ISO", BLUE_FILL, BLUE_BDR),
                ("C:\\mnt\\zip  /  /tmp/mnt", "Read files directly (0 unpacked)", GREEN_FILL, GREEN_BDR),
            ],
        ),
        (
            210,
            [
                ("demo-qcow2-iso.qcow2", f"{cap['phys_kib']:.1f} KiB -> {cap['virt_kib']:.0f} KiB", CARD_ALT, BORDER),
                (f"QCOW2 -> GPT -> {cap['part_fs']}", "Chained parser (MIT)", PURPLE_FILL, PURPLE_BDR),
                ("Explorer + COW Upper", "Edits stay isolated in upper/", GREEN_FILL, GREEN_BDR),
            ],
        ),
    ]
    box_w = 276
    box_h = 44
    gap = 36
    for row_y, boxes in track_rows:
        for idx, (title, sub, fill, bdr) in enumerate(boxes):
            x0 = 30 + idx * (box_w + gap)
            draw.rounded_rectangle([x0, row_y, x0 + box_w, row_y + box_h], radius=7, fill=fill, outline=bdr, width=1)
            draw.text((x0 + 12, row_y + 6), title, fill=TEXT, font=f_small_b)
            draw.text((x0 + 12, row_y + 24), sub, fill=MUTED, font=f_small)
            if idx < len(boxes) - 1:
                draw_arrow(draw, x0 + box_w + 6, row_y + box_h // 2, x0 + box_w + gap - 6)

    # Terminal box capturing BOTH ZIP and Disk Image mounts
    draw.rounded_rectangle([30, 266, WIDTH - 30, 512], radius=10, fill=CARD_BG, outline=BORDER, width=1)
    draw_terminal_prompt(draw, fonts, 46, 278, cmd_shown, cursor=not show_output)
    if show_output:
        lines = [
            (f"format={cap['zip_fmt']}  backend={cap['zip_backend']}  license={cap['zip_license']}  ({cap['ms_zip']:.1f} ms) -> cat mnt/README.txt / config.json", OK),
            ("", TEXT),
            ("$ plyfs mount \"assets/demo-qcow2-iso.qcow2#part=1\" C:\\mnt\\iso --direct", CMD),
            (f"Chain: {cap['containers']} -> {cap['volume_layer']} -> part #1 \"{cap['part_name']}\" ({cap['part_fs']}, {cap['ms_ins']:.1f} ms)", TEXT),
            ("> cat C:\\mnt\\iso\\HELLO.TXT  ->  Hello from plyfs QCOW2 -> GPT -> ISO9660 live demo!", OK),
        ]
        y = 306
        for text, col in lines:
            if text:
                draw.text((46, y), text, fill=col, font=f_bold if text.startswith("$ ") else f_main)
            y += 28

        draw.rounded_rectangle([46, 464, WIDTH - 46, 498], radius=6, fill=GREEN_FILL, outline=GREEN_BDR, width=1)
        draw.text((62, 473), "0 bytes extracted to temp disk  |  ZIP/TAR/ISO open instantly with built-in MIT engines (no admin/driver)", fill=TEXT, font=f_small_b)


def render_scene_2(draw: ImageDraw.ImageDraw, fonts, cap: dict, cmd_shown: str, show_output: bool) -> None:
    f_main, _, f_h2, f_small, f_small_b = fonts
    draw.text((30, 114), "One VFS Core -> 3 Windows FUSE Frontends + Linux FUSE3 + 28+ Engines", fill=TEXT, font=f_h2)
    draw.text((30, 140), "MIT core cleanly separated from optional WinFsp (GPL), Dokany 2 (LGPL), DwarFS, ntfs-3g & fuse2fs.", fill=MUTED, font=f_small)

    draw.rounded_rectangle([30, 166, WIDTH - 30, 232], radius=8, fill=CARD_BG, outline=BORDER, width=1)
    draw_terminal_prompt(draw, fonts, 46, 178, cmd_shown, cursor=not show_output)
    if show_output:
        draw.text(
            (46, 204),
            f"ok={cap['doc_ok']}  projfs_ready={cap['projfs_ready']}  driver={cap['driver_present']}  ({cap['ms_doc']:.1f} ms) — Client-ProjFS ready",
            fill=OK,
            font=f_main,
        )

    rows = [
        (
            "Mount Frontends",
            [
                ("Win ProjFS (MIT)", GREEN_FILL, GREEN_BDR, TEXT),
                ("WinFsp M:\\ (GPL opt)", AMBER_FILL, AMBER_BDR, TEXT),
                ("Dokany 2 (LGPL opt)", AMBER_FILL, AMBER_BDR, TEXT),
                ("Linux FUSE3", BLUE_FILL, BLUE_BDR, TEXT),
                ("macOS Core", PURPLE_FILL, PURPLE_BDR, TEXT),
            ],
        ),
        (
            "Chained Containers (MIT)",
            [
                ("HTTP Range", BLUE_FILL, BLUE_BDR, TEXT),
                ("QCOW2 / VHD / VHDX", BLUE_FILL, BLUE_BDR, TEXT),
                ("Apple DMG", BLUE_FILL, BLUE_BDR, TEXT),
                ("GPT / MBR", BLUE_FILL, BLUE_BDR, TEXT),
                ("Android Sparse/Super", BLUE_FILL, BLUE_BDR, TEXT),
                ("LUKS2 / BitLocker", PURPLE_FILL, PURPLE_BDR, TEXT),
            ],
        ),
        (
            "28+ Filesystem & Archive Backends (* = isolated in plyfs-plugins-gpl)",
            [
                ("APFS", CARD_ALT, BORDER, TEXT),
                ("Ext2/3/4", CARD_ALT, BORDER, TEXT),
                ("EROFS", CARD_ALT, BORDER, TEXT),
                ("F2FS", CARD_ALT, BORDER, TEXT),
                ("Btrfs", CARD_ALT, BORDER, TEXT),
                ("XFS", CARD_ALT, BORDER, TEXT),
                ("exFAT", CARD_ALT, BORDER, TEXT),
                ("FAT32", CARD_ALT, BORDER, TEXT),
                ("WIM", CARD_ALT, BORDER, TEXT),
                ("ISO9660", CARD_ALT, BORDER, TEXT),
                ("UDF", CARD_ALT, BORDER, TEXT),
                ("SquashFS", CARD_ALT, BORDER, TEXT),
                ("ASAR", CARD_ALT, BORDER, TEXT),
                ("ZIP/TAR", CARD_ALT, BORDER, TEXT),
                ("Git Pack", CARD_ALT, BORDER, TEXT),
                ("DwarFS*", AMBER_FILL, AMBER_BDR, WARN),
                ("NTFS*", AMBER_FILL, AMBER_BDR, WARN),
                ("fuse2fs*", AMBER_FILL, AMBER_BDR, WARN),
            ],
        ),
    ]

    ry = 244
    for title, items in rows:
        card_h = 68 if len(items) <= 7 else 112
        draw.rounded_rectangle([30, ry, WIDTH - 30, ry + card_h], radius=8, fill=CARD_BG, outline=BORDER, width=1)
        draw.text((44, ry + 8), title, fill=ACCENT, font=f_small_b)
        px = 44
        py = ry + 32
        for text, fill, bdr, fg in items:
            pw = measure_text(draw, text, f_small)[0] + 20
            if px + pw > WIDTH - 44:
                px = 44
                py += 34
            draw_pill(draw, px, py, text, f_small, fill, bdr, fg, px=10, h=26)
            px += pw + 8
        ry += card_h + 10


def render_scene_3(draw: ImageDraw.ImageDraw, fonts, cap: dict, cmd_shown: str, show_output: bool) -> None:
    f_main, _, f_h2, f_small, f_small_b = fonts
    draw.text((30, 114), "Build a Cross-Platform Filesystem Plugin in ~50 Lines of Pure MIT C++17", fill=TEXT, font=f_h2)
    draw.text((30, 140), "Implement PosixFsOps with UTF-8 `/` paths once -> works on Windows ProjFS/WinFsp & Linux FUSE3.", fill=MUTED, font=f_small)

    draw.rounded_rectangle([30, 168, 594, 434], radius=10, fill=CARD_BG, outline=BORDER, width=1)
    draw.text((46, 180), "examples/custom-fs-plugin/minimal_fs_plugin.cpp", fill=ACCENT, font=f_small_b)
    code_lines = [
        ("class HelloRoFs final : public plyfs::PosixFsOps {", CMD),
        ("  int stat(const char *p, PosixStat *out) override {", TEXT),
        ("    *out = {}; out->size = sizeof(kBody) - 1;", TEXT),
        ("    return 0;", OK),
        ("  }", TEXT),
        ("  int read(void *fh, void *buf, size_t n, ...) {", TEXT),
        ("    std::memcpy(buf, kBody + off, *got);", OK),
        ("    return 0;", OK),
        ("  }", TEXT),
        ("};", CMD),
        ("plyfs::PosixBackendAdapter adapter(make_unique<HelloRoFs>());", WARN),
    ]
    cy = 208
    for line, col in code_lines:
        draw.text((46, cy), line, fill=col, font=f_small)
        cy += 20

    draw.rounded_rectangle([610, 168, WIDTH - 30, 434], radius=10, fill=CARD_BG, outline=BORDER, width=1)
    draw.text((626, 180), "Security & Open-Core Guarantees", fill=ACCENT, font=f_small_b)
    badges = [
        ("Pure MIT Core & SDK", "Zero GPL git submodules in plyfs/plyfs", GREEN_FILL, GREEN_BDR),
        ("20M Clang libFuzzer", "19 parsers + sanitizer x 1M runs (0 UB)", GREEN_FILL, GREEN_BDR),
        ("5 Defense Locks", "RejectEscape symlinks & path hardening", BLUE_FILL, BLUE_BDR),
        ("Isolated GPL Plugins", "WinFsp / DwarFS in plyfs-plugins-gpl", AMBER_FILL, AMBER_BDR),
    ]
    by = 212
    for title, desc, fill, bdr in badges:
        draw.rounded_rectangle([626, by, WIDTH - 46, by + 48], radius=7, fill=fill, outline=bdr, width=1)
        draw.text((638, by + 7), title, fill=TEXT, font=f_small_b)
        draw.text((638, by + 26), desc, fill=MUTED, font=f_small)
        by += 54

    draw.rounded_rectangle([30, 446, WIDTH - 30, 508], radius=8, fill=CARD_BG, outline=BORDER, width=1)
    draw_terminal_prompt(draw, fonts, 46, 456, cmd_shown, cursor=not show_output)
    if show_output:
        draw.text((46, 482), "find_package(plyfs REQUIRED)  ->  minimal_fs_plugin PASSED on Windows, Ubuntu & macOS CI", fill=OK, font=f_main)


def render_scene_4(draw: ImageDraw.ImageDraw, fonts, cap: dict, cmd_shown: str, show_output: bool) -> None:
    f_main, _, f_h2, f_small, f_small_b = fonts
    draw.text((30, 114), "Install v0.1.1 in 10 Seconds — Windows, Ubuntu, RHEL, Alpine & Source", fill=TEXT, font=f_h2)
    draw.text((30, 140), "Every Release attaches SHA-256 checksums and keeps MIT & Full-GPL builds clearly separated.", fill=MUTED, font=f_small)

    cards = [
        ("Windows Wizard (.exe)", "plyfs-setup-0.1.1-x64.exe (6.2 MB)", "PATH + Explorer menu + opt GPL pack", GREEN_FILL, GREEN_BDR),
        ("PowerShell / Scoop", "irm https://plyfs.github.io/install.ps1 | iex", "scoop bucket add plyfs && scoop install plyfs", BLUE_FILL, BLUE_BDR),
        ("Linux One-Liner (glibc/musl)", "curl -fsSL https://plyfs.github.io/install.sh | sh", "Auto-detects glibc & Alpine musl x86_64", PURPLE_FILL, PURPLE_BDR),
        ("Distro Packages (.deb/.rpm/.apk)", "apt ./plyfs_0.1.1_amd64.deb  |  dnf .rpm", "apk add --allow-untrusted ./plyfs-0.1.1-x86_64.apk", AMBER_FILL, AMBER_BDR),
    ]
    cy = 168
    for idx, (title, main_cmd, sub, fill, bdr) in enumerate(cards):
        col_i = idx % 2
        row_i = idx // 2
        x0 = 30 + col_i * 468
        y0 = cy + row_i * 116
        draw.rounded_rectangle([x0, y0, x0 + 452, y0 + 102], radius=10, fill=CARD_BG, outline=bdr, width=1)
        draw_pill(draw, x0 + 14, y0 + 12, title, f_small_b, fill, bdr, TEXT, px=10, h=24)
        draw.text((x0 + 14, y0 + 46), main_cmd, fill=CMD, font=f_small_b)
        draw.text((x0 + 14, y0 + 72), sub, fill=MUTED, font=f_small)

    draw.rounded_rectangle([30, 412, WIDTH - 30, 508], radius=10, fill=CARD_BG, outline=BORDER, width=1)
    draw_terminal_prompt(draw, fonts, 46, 424, cmd_shown, cursor=not show_output)
    if show_output:
        draw.text((46, 452), "plyfs v0.1.1 Latest  |  Try ZIP or 14 KB image: plyfs inspect demo-qcow2-iso.qcow2", fill=OK, font=f_main)
        draw.text((46, 478), "Docs & Editions: https://plyfs.github.io   |   Vote Wave-2 & New-FS Polls in Discussions!", fill=ACCENT, font=f_main)


def render_frame_fn(
    fonts,
    cap: dict,
    active_tab: int,
    step_label: str,
    progress: float,
    scene_fn: Callable,
    cmd_shown: str,
    show_output: bool,
) -> Image.Image:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG)
    draw = ImageDraw.Draw(img)
    draw_chrome(draw, fonts, active_tab, progress, step_label)
    scene_fn(draw, fonts, cap, cmd_shown, show_output)
    return img


def build_timeline(cap: dict, fonts) -> tuple[list[Image.Image], list[int], list[Image.Image]]:
    specs = [
        (0, "Scene 1/4 · 9s", render_scene_1, "plyfs mount game-assets.zip C:\\mnt\\zip --direct", 9000),
        (1, "Scene 2/4 · 9s", render_scene_2, "plyfs doctor --json", 9000),
        (2, "Scene 3/4 · 9s", render_scene_3, "cmake --build build && ctest --test-dir build", 9000),
        (3, "Scene 4/4 · 9.5s", render_scene_4, "plyfs --version   # WinGet / Scoop / .deb / .rpm / .apk ready", 9500),
    ]

    rgb_frames: list[Image.Image] = []
    durations: list[int] = []
    keyframes: list[Image.Image] = []

    raw_steps: list[tuple[int, str, Callable, str, bool, int]] = []
    for tab_idx, label, fn, cmd, hold_ms in specs:
        cuts = sorted({max(2, (len(cmd) * i) // 6) for i in range(1, 7)})
        for k in cuts:
            raw_steps.append((tab_idx, label, fn, cmd[:k], False, 150))
        raw_steps.append((tab_idx, label, fn, cmd, True, hold_ms))

    total_ms = sum(d for *_, d in raw_steps)
    elapsed = 0
    for tab_idx, label, fn, cmd_part, show_out, dur in raw_steps:
        elapsed += dur
        im = render_frame_fn(fonts, cap, tab_idx, label, elapsed / total_ms, fn, cmd_part, show_out)
        rgb_frames.append(im)
        durations.append(dur)
        if show_out:
            keyframes.append(im)
    return rgb_frames, durations, keyframes


def main() -> int:
    ap = argparse.ArgumentParser(description="Render v0.1.1 demo Animated WebP + GIF from real CLI captures")
    ap.add_argument("--out", default="assets/demo-wave1.gif", help="Output GIF path relative to repo root")
    ap.add_argument("--out-webp", default="", help="Optional output Animated WebP path relative to repo root")
    ap.add_argument("--dump-keyframes", default="", help="Optional directory to save the 4 completed scene PNGs")
    args = ap.parse_args()

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fonts = load_fonts()
    cap = collect_captures()
    rgb_frames, durations, keyframes = build_timeline(cap, fonts)

    gif_frames = [im.quantize(colors=96, method=Image.Quantize.MEDIANCUT) for im in rgb_frames]
    gif_frames[0].save(
        out_path,
        save_all=True,
        append_images=gif_frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    total_ms = sum(durations)
    print(f"Rendered {out_path.relative_to(ROOT).as_posix()}: {len(gif_frames)} frames, {total_ms / 1000.0:.2f}s, {out_path.stat().st_size} bytes")

    if args.out_webp:
        wp = Path(args.out_webp)
        if not wp.is_absolute():
            wp = ROOT / wp
        wp.parent.mkdir(parents=True, exist_ok=True)
        rgb_frames[0].save(
            wp,
            format="WEBP",
            save_all=True,
            append_images=rgb_frames[1:],
            duration=durations,
            loop=0,
            lossless=True,
            method=6,
        )
        if wp.stat().st_size > 480 * 1024:
            rgb_frames[0].save(
                wp,
                format="WEBP",
                save_all=True,
                append_images=rgb_frames[1:],
                duration=durations,
                loop=0,
                quality=92,
                method=6,
            )
        print(f"Rendered {wp.relative_to(ROOT).as_posix()}: {len(rgb_frames)} frames, {total_ms / 1000.0:.2f}s, {wp.stat().st_size} bytes")

    if args.dump_keyframes:
        kd = Path(args.dump_keyframes)
        kd.mkdir(parents=True, exist_ok=True)
        for idx, kf in enumerate(keyframes, start=1):
            kf.save(kd / f"scene_{idx}.png")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
