# [KRYCY26Z] Projekt 13: Automatyzacja obsługi zgłoszeń phishingowych

Modularny, deterministyczny pipeline w języku Python do zautomatyzowanej analizy wiadomości e-mail (`.eml` / `.msg`) pod kątem phishingu — od parsowania nagłówków i załączników, przez wzbogacanie Threat Intelligence, skanowanie YARA/OOXML i sandbox, po wyjaśnialny scoring, ewaluację na korpusie 100 wiadomości oraz eksport IoC do MISP.

## Status etapów

- [x] **PH.1** — Parsowanie wiadomości w formatach `.eml` i `.msg`
- [x] **PH.2** — Analiza nagłówków: SPF, DKIM, DMARC, ścieżka relayów
- [x] **PH.3** — Ekstrakcja i wzbogacanie URL oraz załączników (VirusTotal, URLhaus, MalwareBazaar)
- [x] **PH.4** — Analiza załączników: skan YARA, `python-magic`, inspektor OOXML (`.docx`) oraz chmurowy sandbox `filescan.io` (uzasadniona alternatywa dla lokalnego CAPE)
- [x] **PH.5** — Werdykt (`BENIGN` / `SUSPICIOUS` / `PHISHING`) z punktacją 0–100 i listą przesłanek
- [x] **PH.6** — Korpus 100 wiadomości (50 `phishing` / 50 `ham`), macierz pomyłek i analiza błędów
- [x] **PH.7** — Eksport zweryfikowanych IoC do MISP (21 zdarzeń, 124 atrybuty, 63 z `to_ids=True`, `0 FP`)
- [ ] **PH.8** *(Nice-to-have)* — Automatyczne zakładanie case'u w platformie z projektu 10
- [ ] **PH.9** *(Nice-to-have)* — Porównanie werdyktu deterministycznego z klasyfikacją LLM

### Rozszerzenia (do realizacji min. 1 obowiązkowe)

- [ ] **X.1** — Techniki unikania detekcji (kody QR, HTML smuggling, przekierowania warunkowe)
- [X] **X.2** — Ślepy test na świeżym zbiorze zgłoszeń nieużywanym w rozwoju
- [ ] **X.3** — Pomiar oszczędności czasu analityka z pipeline'em i bez

---

## Architektura pipeline'u

1. **PH.1 / PH.2 (`src/phase2_parser.py`)** — parsuje surowe wiadomości `.eml`/`.msg`, ekstrahuje nagłówki, wyniki SPF/DKIM/DMARC, URL-e oraz załączniki (SHA-256) i zapisuje raporty w `output/json/`. Działa w 100% offline.
2. **PH.3 (`src/phase3_enrichment.py`)** — wzbogaca hosty i hashe załączników przez API VirusTotal (`VT_API_KEY`) oraz abuse.ch URLhaus i MalwareBazaar (`ABUSECH_AUTH_KEY`), filtruje szum i buforuje odpowiedzi w `output/ti_cache.json`.
3. **PH.4 (`src/phase4_analysis.py`, `src/ph4/`)** — wykonuje triage MIME (`file_triage.py`), skanowanie regułami `rules/phishing_attachments.yar` (`yara_scanner.py`), inspekcję struktury XML dokumentów `.docx` (`ooxml_inspector.py`: podmienione hiperłącza i callback phishing TOAD) oraz selektywną analizę w `filescan.io` (`filescan_client.py`).
4. **PH.5 / PH.6 (`src/phase5_scoring.py`)** — agreguje sygnały w wynik **0–100** z limitami anty-inflacyjnymi, zapisuje sekcję `scoring` do raportów JSON oraz generuje raporty `output/ph5_results.csv` i `output/ph5_report.md` z macierzą pomyłek.
5. **PH.7 (`src/phase7_misp.py`)** — buduje zdarzenia MISP dla potwierdzonych wykryć (`verdict == "PHISHING"`), filtruje legalną infrastrukturę (np. `safelinks.protection.outlook.com`) z flagi `to_ids`, chroni przed duplikatami przez `output/misp_export_cache.json` i wspiera tryb offline `--dry-run`.

---

## Struktura projektu

```text
phishing-project/
├── rules/
│   └── phishing_attachments.yar   # Reguły YARA (HTML smuggling, PDF, ISO, ICS)
├── src/
│   ├── phase2_parser.py           # PH.1/PH.2: parser .eml/.msg i analiza nagłówków
│   ├── phase3_enrichment.py       # PH.3: VirusTotal + abuse.ch
│   ├── phase4_analysis.py         # PH.4: punkt wejścia analizy załączników
│   ├── ph4/
│   │   ├── analyzer.py            # Orkiestrator analizy załączników
│   │   ├── file_triage.py         # python-magic i bramka decyzyjna sandboxa
│   │   ├── yara_scanner.py        # Skaner YARA
│   │   ├── ooxml_inspector.py     # Inspektor .docx (spoofed links, TOAD)
│   │   └── filescan_client.py     # Klient API filescan.io z lokalnym cache
│   ├── phase5_scoring.py          # PH.5/PH.6: scoring, werdykty, metryki, raporty
│   └── phase7_misp.py             # PH.7: eksport IoC do MISP (REST API + --dry-run)
├── tests/
│   ├── test_parser.py             # Testy PH.1/PH.2
│   ├── test_enrichment.py         # Testy PH.3
│   ├── test_phase4.py             # Testy PH.4 (w tym OOXML)
│   ├── test_phase5.py             # Testy PH.5/PH.6
│   └── test_phase7.py             # Testy PH.7 (filtrowanie to_ids, OOXML, cache)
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

Uzupełnij klucze API w pliku `.env` (ignorowanym przez Git):
- `VT_API_KEY` — VirusTotal API (PH.3)
- `ABUSECH_AUTH_KEY` — abuse.ch URLhaus & MalwareBazaar Auth-Key (PH.3)
- `FILESCAN_API_KEY` — filescan.io API (PH.4)
- `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFY_SSL` — połączenie z instancją MISP (PH.7)

### Uruchomienie pipeline'u

```bash
python src/phase2_parser.py
python src/phase3_enrichment.py
python src/phase4_analysis.py
python src/phase5_scoring.py
python src/phase7_misp.py
```

Przydatne tryby pomocnicze:

```bash
# Podgląd werdyktu PH.5 dla jednego pliku bez zapisu
python src/phase5_scoring.py --only-file phish_47.json --no-write-json

# Eksport PH.7 bez połączenia z serwerem MISP (zapis payloadów do output/misp_events/)
python src/phase7_misp.py --only-file phish_47.json --dry-run
```

### Testy jednostkowe

```bash
pytest -v
```

Wszystkie **19 testów** działa w pełni offline (z mockowaniem zapytań sieciowych, API MISP i cache).

---

## Wyniki ewaluacji (PH.6) i eksportu MISP (PH.7)

Progi decyzyjne ustalone domenowo: **`BENIGN`** (0–29), **`SUSPICIOUS`** (30–59), **`PHISHING`** (60–100).

### Rozkład werdyktów (korpus: 50 `ham` / 50 `phishing`)

| Klasa rzeczywista | Liczba | `BENIGN` | `SUSPICIOUS` | `PHISHING` |
| :--- | :---: | :---: | :---: | :---: |
| `ham` | 50 | 49 | 1 | 0 |
| `phishing` | 50 | 17 | 12 | 21 |

### Metryki i macierz pomyłek

| Tryb operacyjny | Próg | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Detekcja / kwarantanna** (`SUSPICIOUS` + `PHISHING`) | >= 30 | 33 | 1 | 49 | 17 | **97.1%** | **66.0%** | **78.6%** | 82.0% |
| **Automatyczna blokada / eksport MISP** (`PHISHING`) | >= 60 | 21 | 0 | 50 | 29 | **100.0%** | **42.0%** | **59.2%** | 71.0% |

### Podsumowanie eksportu do MISP 3.0.2 (PH.7)

- **Wyeksportowane zdarzenia:** 21 / 21 potwierdzonych wiadomości `PHISHING` (`0` błędów, `0 FP` w bazie MISP)
- **Wyeksportowane atrybuty:** 124 łącznie, w tym **63** z flagą `to_ids=True` (złośliwe domeny, URL-e, hashe `filename|sha256` oraz ukryte cele OOXML)
- **Korelacje:** MISP automatycznie wykrył korelacje między powiązanymi kampaniami phishingowymi (zdarzenia `#2`–`#7`, `#10`–`#12`)

### Kluczowe wnioski z analizy błędów

- **Zero fałszywych blokad (`FP = 0` dla `PHISHING`):** żaden legalny e-mail nie trafił do automatycznej blokady ani do MISP.
- **Jedyny False Positive w kwarantannie (`ham_31.json`, 50 pkt):** wynika z efektu *domain rot* (historycznie legalna domena `legrandsaut.org` została przejęta po latach).
- **Luka sandboxa wobec nowoczesnych `.docx`:** pliki callback phishingowe (`phish_43`, `phish_45`) oraz dokument z podmienionym polem `HYPERLINK` (`phish_47`: `qrco.de` maskowane jako `amazon.com`) zwracają `NO_THREAT` w sandboxie; wykrycie domknął statyczny moduł `src/ph4/ooxml_inspector.py`.
- **False Negatives (17 próbek):** obejmują szum marketingowy/graymail z honeypota oraz świeże kampanie socjotechniczne bez reputacji w TI (uzasadnienie dla porównania z klasyfikacją LLM w etapie `PH.9`).
## Ślepy test (X.2 — walidacja na nowych danych)

W celu weryfikacji braku przeuczenia wag scoringowych przeprowadzono ślepy test na **50 nieużywanych wcześniej wiadomościach** (25 `ham` z `easy_ham` + 25 `phishing` z `phishing_pot`, `seed=42`) z automatyczną deduplikacją po sumach kontrolnych **SHA-256** (wykluczono 150 hashy ze zbioru głównego, przeciek danych = `0`).

Wszystkie etapy pipeline'u (**PH.2 → PH.3 → PH.4 → PH.5**) uruchomiono z zamrożonymi wagami i progami decyzyjnymi (`30` / `60`) bez jakichkolwiek modyfikacji.

### Porównanie wyników: zbiór główny (PH.6) vs ślepy test (X.2)

| Tryb operacyjny | Zbiór | N | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Kwarantanna (`>= 30`) | PH.6 (główny) | 100 | 33 | 1 | 49 | 17 | **97.1%** | **66.0%** | **78.6%** | 82.0% |
| Kwarantanna (`>= 30`) | X.2 (ślepy) | 50 | 13 | 0 | 25 | 12 | **100.0%** | **52.0%** | **68.4%** | 76.0% |
| Automatyczna blokada (`>= 60`) | PH.6 (główny) | 100 | 21 | 0 | 50 | 29 | **100.0%** | **42.0%** | **59.2%** | 71.0% |
| Automatyczna blokada (`>= 60`) | X.2 (ślepy) | 50 | 8 | 0 | 25 | 17 | **100.0%** | **32.0%** | **48.5%** | 66.0% |

### Główne wnioski z X.2
* **Zero fałszywych alarmów (`0 FP`, `Precision = 100%`)** w obu trybach operacyjnych — zamrożone reguły nie przeuczyły się na klasie `ham`.
* **Niższy Recall niż w PH.6** wynika ze składu losowej próbki: w 25 nowych phishingach nie wystąpiły załączniki (warstwa PH.4 nie mogła przyznać punktów), a bazy *abuse.ch* (`URLhaus`, `MalwareBazaar`) ponownie odnotowały `0` trafień.
* **12 przeoczonych przypadków (`FN`)** wynika głównie z nadużywania legalnych usług chmurowych/ESP i skracaczy URL (*Living off Trusted Sites*, np. `firebaseapp.com`, `storage.googleapis.com`, `run.app`, `tinyurl.com`), świeżych domen nieznanych w VirusTotal oraz ograniczeń sztywnych wyrażeń regularnych wobec parafraz, obfuskacji (`Iedger`) i wiadomości wielojęzycznych — co stanowi bezpośrednie uzasadnienie dla modułu **PH.9 (LLM)**.

### Uruchomienie ślepego testu
```bash
# 1. Przygotowanie zbioru ślepego z weryfikacją SHA-256
python src/prepare_blind_test_x2.py

# 2. Podgląd liczby zapytań API (offline)
python src/run_blind_test_x2.py --dry-run

# 3. Pełne uruchomienie zamrożonego pipeline'u i wygenerowanie raportu
python src/run_blind_test_x2.py --skip-parse

```
