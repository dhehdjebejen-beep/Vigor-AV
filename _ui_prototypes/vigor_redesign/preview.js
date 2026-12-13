"use strict";
(() => {
  const screens = window.VIGOR_SCREENS || [];
  const $ = id => document.getElementById(id);
  const copy = {
    ru: { intro: "Обзор интерфейса · реальные снимки WPF", locale: "Язык", size: "Окно", original: "Открыть PNG", eyebrow: "ПРЕДПРОСМОТР", note: "Снимки настоящего приложения с синтетическими данными. Для проверки действий используйте WPF-приложение.", sheet: "Все экраны на одном листе", screens: "Экраны", pixels: "пикс.", skip: "К просмотру" },
    en: { intro: "Interface tour · actual WPF captures", locale: "Language", size: "Window", original: "Open PNG", eyebrow: "PREVIEW", note: "Actual application captures with synthetic data. Use the WPF application to verify actions.", sheet: "All screens on one sheet", screens: "Screens", pixels: "px", skip: "Skip to preview" }
  };
  function render() {
    const params = new URLSearchParams(location.search);
    const locale = params.get("lang") === "en" ? "en" : "ru";
    const text = copy[locale];
    const page = screens.find(s => s.id === params.get("screen")) || screens[0];
    if (!page) { $("caption").textContent = "Run scripts/refresh_ui_preview.py after the WPF visual test."; return; }
    const captures = page.captures.filter(c => c.language === locale);
    const capture = captures.find(c => c.window === Number(params.get("size"))) || captures[0];
    const normalized = new URL(location.href);
    normalized.search = new URLSearchParams({ screen: page.id, lang: locale, size: String(capture.window) });
    history.replaceState(null, "", normalized);
    document.documentElement.lang = locale;
    document.title = `Vigor v5.1 — ${page[locale]}`;
    $("locale").value = locale;
    for (const id of ["intro", "original", "eyebrow", "note", "sheet"]) $(id).textContent = text[id];
    $("locale-label").textContent = text.locale;
    $("size-label").textContent = text.size;
    document.querySelector(".skip").textContent = text.skip;
    $("title").textContent = page[locale];
    $("studies").textContent = locale === "ru" ? "Интерактивные варианты нового оформления:" : "Interactive design studies (Russian):";
    $("blue-study").textContent = locale === "ru" ? "Синяя мастерская" : "Blue workspace";
    $("violet-study").textContent = locale === "ru" ? "Исследовательский стол" : "Violet desk";
    $("screens").setAttribute("aria-label", text.screens);
    $("screens").replaceChildren(...screens.map(screen => {
      const link = document.createElement("a");
      const query = new URLSearchParams({ screen: screen.id, lang: locale, size: String(capture.window) });
      link.href = `?${query}`;
      link.textContent = screen[locale];
      if (screen.id === page.id) link.setAttribute("aria-current", "page");
      link.addEventListener("click", event => {
        if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault(); history.pushState(null, "", link.href); render();
        $("screens").querySelector('[aria-current="page"]').focus({ preventScroll: true });
      });
      return link;
    }));
    $("size").replaceChildren(...captures.map(c => new Option(String(c.window), String(c.window), false, c === capture)));
    const path = `screenshots/${capture.file}`;
    const img = $("preview");
    img.width = capture.width; img.height = capture.height;
    img.alt = `${page[locale]} · ${locale === "ru" ? "Русский" : "English"} · Vigor Scanner`;
    img.src = path;
    $("original").href = $("image-link").href = path;
    $("image-link").setAttribute("aria-label", `${text.original}: ${page[locale]}`);
    $("sheet").href = `screenshots/contact-sheet-${locale}.jpg`;
    const format = new Intl.NumberFormat(locale);
    $("caption").textContent = `${page[locale]} · ${format.format(capture.width)} × ${format.format(capture.height)} ${text.pixels} · SHA-256 ${capture.sha256.slice(0, 12)}`;
  }
  for (const [id, param] of [["locale", "lang"], ["size", "size"]]) $(id).addEventListener("change", () => {
    const url = new URL(location.href); url.searchParams.set(param, $(id).value);
    history.pushState(null, "", url); render();
  });
  addEventListener("popstate", render);
  render();
})();
