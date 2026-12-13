# [KRYCY26Z] Projekt 13: Automatyzacja obsługi zgłoszeń phishingowych

Modularny, deterministyczny pipeline w języku Python do zautomatyzowanej analizy wiadomości e-mail (`.eml` / `.msg`) pod kątem phishingu. Łączy analizę nagłówków i autentykacji poczty, wzbogacanie Threat Intelligence, wielowarstwową inspekcję załączników (w tym statyczną inspekcję OOXML) oraz wyjaśnialny silnik scoringowy z generowaniem metryk skuteczności.

## Status etapów

- [x] **PH.2** — Parser wiadomości (`.eml` / `.msg`), ekstrakcja nagłówków, wyników SPF/DKIM/DMARC, URL-i oraz załączników (SHA-256)
- [x] **PH.3** — Threat Intelligence: VirusTotal, abuse.ch URLhaus i MalwareBazaar z lokalnym cache (`output/ti_cache.json`)
- [x] **PH.4** — Analiza załączników: triage (`python-magic`), skanowanie YARA, inspektor OOXML (`.docx`: podmienione hiperłącza i callback phishing TOAD) oraz chmurowy sandbox `filescan.io` z cache (`output/sandbox_cache.json`)
- [x] **PH.5** — Silnik scoringowy (0–100), trzyklasowy werdykt (`BENIGN` / `SUSPICIOUS` / `PHISHING`), czytelne uzasadnienia, macierz pomyłek oraz eksport raportów CSV i Markdown

---

## Architektura pipeline'u

1. **PH.2 (`src/phase2_parser.py`)** — przetwarza surowe wiadomości `.eml`/`.msg`, zapisuje znormalizowane raporty w `output/json/` oraz ekstrahuje załączniki na dysk wraz z sumami kontrolnymi SHA-256. Działa w 100% offline.
2. **PH.3 (`src/phase3_enrichment.py`)** — odpytuje reputację domen/URL-i oraz hashy załączników w VirusTotal (`VT_API_KEY`) oraz abuse.ch URLhaus i MalwareBazaar (`ABUSECH_AUTH_KEY`), filtruje szum i buforuje odpowiedzi w `output/ti_cache.json`.
3. **PH.4 (`src/phase4_analysis.py`, `src/ph4/`)** — wykonuje lokalny triage typów MIME (`file_triage.py`), skanowanie regułami `rules/phishing_attachments.yar` (`yara_scanner.py`), bezpieczne rozpakowywanie XML w dokumentach `.docx` (`ooxml_inspector.py`) oraz selektywną detonację zakwalifikowanych plików w `filescan.io` (`filescan_client.py`).
4. **PH.5 (`src/phase5_scoring.py`)** — agreguje sygnały ze wszystkich warstw w wynik **0–100** z limitami anty-inflacyjnymi (np. maks. +45 pkt za błędy autentykacji, brak punktów ujemnych za `NO_THREAT` z sandboxa), dopisuje sekcję `scoring` do raportów JSON i generuje zbiorcze raporty `output/ph5_results.csv` oraz `output/ph5_report.md`.

---

## Struktura projektu

```text
phishing-project/
├── rules/
│   └── phishing_attachments.yar   # Reguły YARA (HTML smuggling, PDF, ISO, ICS)
├── src/
│   ├── phase2_parser.py           # PH.2: parser .eml/.msg
│   ├── phase3_enrichment.py       # PH.3: VirusTotal + abuse.ch
│   ├── phase4_analysis.py         # PH.4: punkt wejścia CLI
│   ├── ph4/
│   │   ├── analyzer.py            # Orkiestrator analizy załączników
│   │   ├── file_triage.py         # python-magic i bramka decyzyjna sandboxa
│   │   ├── yara_scanner.py        # Skaner YARA
│   │   ├── ooxml_inspector.py     # Inspektor .docx (spoofed links, TOAD)
│   │   └── filescan_client.py     # Klient API filescan.io z lokalnym cache
│   └── phase5_scoring.py          # PH.5: scoring, werdykty, metryki, raporty
├── tests/
│   ├── test_parser.py             # Testy PH.2
│   ├── test_enrichment.py         # Testy PH.3
│   ├── test_phase4.py             # Testy PH.4 (w tym OOXML)
│   └── test_phase5.py             # Testy PH.5 (wagi, progi, metryki, eksport)
├── output/
│   ├── json/                      # Raporty jednostkowe JSON (100 wiadomości)
│   ├── ph5_results.csv            # Zbiorcza tabela wyników PH.5
│   └── ph5_report.md              # Raport skuteczności i analiza FP/FN
├── .env.example                   # Szablon zmiennych środowiskowych
└── requirements.txt               # Zależności Pythona
```

---

## Instalacja i uruchomienie

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Uzupełnij klucze API w pliku `.env` (plik jest ignorowany przez Git):
- `VT_API_KEY` — VirusTotal API (PH.3)
- `ABUSECH_AUTH_KEY` — abuse.ch URLhaus & MalwareBazaar Auth-Key (PH.3)
- `FILESCAN_API_KEY` — filescan.io API (PH.4)

### Uruchomienie pełnego pipeline'u

```bash
python src/phase2_parser.py
python src/phase3_enrichment.py
python src/phase4_analysis.py
python src/phase5_scoring.py
```

Podgląd werdyktu dla pojedynczego raportu bez nadpisywania plików JSON:

```bash
python src/phase5_scoring.py --only-file phish_47.json --no-write-json
```

### Uruchomienie testów jednostkowych

```bash
pytest -v
```

Wszystkie **15 testów** (`test_parser.py`, `test_enrichment.py`, `test_phase4.py`, `test_phase5.py`) działają w pełni offline (z mockowaniem zapytań sieciowych i cache).

---

## Finalne wyniki ewaluacji (korpus: 50 `ham` / 50 `phishing`)

Progi decyzyjne ustalone domenowo: **`BENIGN`** (0–29), **`SUSPICIOUS`** (30–59), **`PHISHING`** (60–100).

### Rozkład werdyktów

| Klasa rzeczywista | Liczba | `BENIGN` | `SUSPICIOUS` | `PHISHING` |
| :--- | :---: | :---: | :---: | :---: |
| `ham` | 50 | 49 | 1 | 0 |
| `phishing` | 50 | 17 | 12 | 21 |

### Metryki i macierz pomyłek

| Tryb operacyjny | Próg | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Detekcja / kwarantanna** (`SUSPICIOUS` + `PHISHING`) | >= 30 | 33 | 1 | 49 | 17 | **97.1%** | **66.0%** | **78.6%** | 82.0% |
| **Automatyczna blokada** (tylko `PHISHING`) | >= 60 | 21 | 0 | 50 | 29 | **100.0%** | **42.0%** | **59.2%** | 71.0% |

### Wkład warstw (liczba wiadomości z wynikiem > 0 pkt)

| Warstwa | Zakres | `ham` (>0 pkt) | `phishing` (>0 pkt) |
| :--- | :--- | :---: | :---: |
| **PH.2** | Nagłówki, SPF/DKIM/DMARC, heurystyka socjotechniki | 9 | 35 |
| **PH.3** | Threat Intelligence (VirusTotal, URLhaus, MalwareBazaar) | 4 | 29 |
| **PH.4** | Załączniki (`python-magic`, YARA, OOXML, `filescan.io`) | 0 | 14 |

### Kluczowe wnioski z analizy błędów

- **Zero fałszywych blokad (`FP = 0` dla `PHISHING`):** żaden legalny e-mail nie przekroczył progu automatycznej blokady (60 pkt).
- **Jedyny False Positive w kwarantannie (`ham_31.json`, 50 pkt):** wynika z efektu *domain rot* — historycznie legalna domena sportowa `legrandsaut.org` wygasła po latach i została przejęta pod hazard/phishing (4 detekcje VirusTotal).
- **Luka sandboxa wobec nowoczesnych `.docx`:** pliki callback phishingowe (TOAD: `phish_43`, `phish_45`) oraz dokument z podmienionym polem `HYPERLINK` (`phish_47`: `qrco.de` maskowane jako `amazon.com`) nie zawierają makr ani exploitów, przez co zwracają `NO_THREAT` w sandboxie i `0` trafień w surowej YARZE. Dedykowany moduł `src/ph4/ooxml_inspector.py` domknął tę lukę statycznie.
- **False Negatives (17 próbek):** obejmują głównie marketing/graymail obecny w korpusie honeypotowym, czysty spam tekstowy bez linków/załączników oraz świeże kampanie bez jeszcze zbudowanej reputacji w Threat Intelligence.
