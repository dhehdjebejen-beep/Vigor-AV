"""Publish reviewed WPF captures as a dependency-free, local preview.

Run only after the actual WPF window test passes. Pillow is used for contact
sheets; no scanned payload or private IP log is copied into the preview.
"""
from pathlib import Path
import hashlib
import json
import shutil
from datetime import datetime
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "target/ui-checks"
DESTINATION = ROOT / "_ui_prototypes/vigor_redesign"
PAGES = [
    ("home", "Обзор", "Overview", "dashboard-{lang}-{size}.png", [1240, 1080]),
    ("scan", "Сканирование", "Scan setup", "scanner-setup-{lang}.png", [1240]),
    ("results", "Результаты", "Results", "results-{lang}-{size}.png", [1240, 1080]),
    ("file", "Сведения о файле", "File inspector", "file-inspector-{lang}.png", [1240]),
    ("vault", "Карантин", "Quarantine", "quarantine-{lang}-1080.png", [1080]),
    ("vault-inspector", "Осмотр в карантине", "Vault inspector", "vault-inspector-{lang}-{size}.png", [1240, 1080]),
    ("settings", "Настройки", "Settings", "settings-{lang}-{size}.png", [1240, 1080]),
    ("system", "Система", "System", "diagnostics-{lang}-{size}-top.png", [1240, 1080]),
    ("hosts", "Файл hosts", "Hosts file", "diagnostics-{lang}-{size}-HostsTile.png", [1240, 1080]),
    ("tools", "Системные инструменты", "System tools", "diagnostics-{lang}-{size}-ToolsTile.png", [1240, 1080]),
    ("processes", "Процессы и PowerShell", "Processes and PowerShell", "diagnostics-{lang}-{size}-EnvironmentTile.png", [1240, 1080]),
    ("network", "Сетевые подключения", "Network connections", "diagnostics-{lang}-{size}-NetworkTile.png", [1240, 1080]),
    ("hosts-editor", "Редактор hosts", "Hosts editor", "hosts-editor-{lang}.png", [720]),
    ("help", "Справка", "Help", "help-{lang}.png", [1080]),
    ("eula", "Соглашение", "Agreement", "eula-{lang}.png", [600]),
]


def refresh():
    verification = json.loads((SOURCE / "presentation-verification.json").read_text(encoding="utf-8-sig"))
    for item in verification:
        assert hashlib.sha256((SOURCE / item["file"]).read_bytes()).hexdigest() == item["sha256"], item["file"]
    log = (SOURCE / "window-click-through.log").read_text(encoding="utf-8-sig")
    assert "Window, application and dispatcher closed cleanly" in log and "Failure:" not in log
    started = datetime.fromisoformat(log.split(" ", 1)[0]).timestamp()
    captures = DESTINATION / "screenshots"
    captures.mkdir(parents=True, exist_ok=True)
    pages = []
    # Validate the entire set before publishing any captures.
    for identity, ru, en, pattern, sizes in PAGES:
        page = dict(id=identity, ru=ru, en=en, captures=[])
        for language in ["ru", "en"]:
            for size in sizes:
                filename = pattern.format(lang=language, size=size)
                source = SOURCE / filename
                assert source.stat().st_mtime >= started - 1, f"Stale capture: {filename}"
                with Image.open(source) as image:
                    width, height = image.size
                page["captures"].append(dict(file=filename, language=language, window=size, width=width,
                                             height=height, sha256=hashlib.sha256(source.read_bytes()).hexdigest()))
        pages.append(page)
    for page in pages:
        for capture in page["captures"]:
            shutil.copyfile(SOURCE / capture["file"], captures / capture["file"])
    for language in ["ru", "en"]:
        sheet = Image.new("RGB", (1600, 5 * 320), "#111317")
        draw = ImageDraw.Draw(sheet)
        font = ImageFont.truetype("C:/Windows/Fonts/segoeui.ttf", 18)
        for index, page in enumerate(pages):
            capture = next(c for c in page["captures"] if c["language"] == language)
            with Image.open(captures / capture["file"]) as image:
                thumbnail = image.convert("RGB")
                thumbnail.thumbnail((504, 278), Image.Resampling.LANCZOS)
            x, y = (index % 3) * 533 + 14, (index // 3) * 320 + 8
            draw.text((x, y), f"{index + 1:02}  {page[language]}", fill="#dbe6e2", font=font)
            sheet.paste(thumbnail, (x, y + 31))
        sheet.save(captures / f"contact-sheet-{language}.jpg", quality=90, optimize=True)
    (DESTINATION / "screens.json").write_text(json.dumps(pages, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (DESTINATION / "screens.js").write_text("window.VIGOR_SCREENS = " + json.dumps(pages, ensure_ascii=False) + ";\n", encoding="utf-8")
    print(f"Published {sum(len(p['captures']) for p in pages)} verified captures across {len(pages)} screens.")


if __name__ == "__main__":
    refresh()
