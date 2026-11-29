# [KRYCY26Z] Projekt 13: Automatyzacja obsługi zgłoszeń phishingowych

Pipeline do automatycznej analizy zgłoszeń phishingowych (od parsowania wiadomości `.eml`/`.msg`, przez analizę nagłówków, wzbogacanie TI, skanowanie YARA i detonację w CAPE, po werdykt, ewaluację LLM i eksport IoC do MISP).

## Status realizacji wymagań
- [x] PH.1 – Parsowanie `.eml` *(w trakcie: obsługa `.msg`)*
- [x] PH.2 – Analiza nagłówków (SPF, DKIM, DMARC, ścieżka relayów)
- [ ] PH.3 – Ekstrakcja i wzbogacanie URL oraz załączników (TI)
- [ ] PH.4 – Detonacja w CAPE Sandbox oraz skanowanie YARA
- [ ] PH.5 – Werdykt z uzasadnieniem
- [ ] PH.6 – Korpus 100 wiadomości (50 phishing / 50 ham) i macierz pomyłek
- [ ] PH.7 – Eksport IoC do MISP
- [ ] PH.9 (Nice-to-have) – Porównanie werdyktu z klasyfikacją LLM

## Struktura projektu
- `src/phase2_parser.py` – parser plików `.eml`, analiza nagłówków, ekstrakcja URL i załączników do JSON
- `src/pick_attachments.py` – skrypt doboru zróżnicowanych próbek z załącznikami z korpusu `phishing_pot`
- `output/json/` – wygenerowane raporty pośrednie (JSON)

## Uruchomienie
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python src/phase2_parser.py


