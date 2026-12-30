# Nedry project page

Static site: plain HTML, CSS and JavaScript, no build step, no external requests. English at `index.html`, Spanish at `es/index.html`.

Preview it from the repository root with `python3 -m http.server -d site` and open http://localhost:8000/ (or `/es/`).

Test it with `./dev.sh --browser node web/test/site.mjs`. When you change a text, change it in both languages.

`llms.txt` is the same for assistants, only in English ([format](https://llmstxt.org)). The test checks that the files and sections it names exist.

It is published from `main` by `.github/workflows/pages.yml`; the same files are served under `/nedry/` on GitHub Pages.

Fonts: Martian Mono (SIL Open Font License, see `fonts/OFL.txt`), self-hosted from `@fontsource-variable/martian-mono`.
