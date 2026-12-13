# Raport skuteczności silnika scoringowego (PH.5)

- **Data wygenerowania:** 2026-12-13 20:56 UTC
- **Liczba przeanalizowanych wiadomości:** 100
- **Progi decyzyjne:** `BENIGN` (0–29), `SUSPICIOUS` (30–59), `PHISHING` (60–100)

## 1. Rozkład werdyktów według etykiety bazowej (`ground_truth`)

| Klasa rzeczywista | Liczba | BENIGN | SUSPICIOUS | PHISHING |
| :--- | :---: | :---: | :---: | :---: |
| `ham` | 50 | 49 | 1 | 0 |
| `phishing` | 50 | 17 | 12 | 21 |

## 2. Metryki klasyfikacji i macierz pomyłek

| Tryb operacyjny | Próg | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Detekcja / kwarantanna** (`SUSPICIOUS` + `PHISHING`) | >= 30 | 33 | 1 | 49 | 17 | **97.1%** | **66.0%** | **78.6%** | 82.0% |
| **Automatyczna blokada** (tylko `PHISHING`) | >= 60 | 21 | 0 | 50 | 29 | **100.0%** | **42.0%** | **59.2%** | 71.0% |

## 3. Wkład poszczególnych warstw pipeline'u (liczba maili z punktami > 0)

| Warstwa | Opis | HAM (>0 pkt) | PHISHING (>0 pkt) |
| :--- | :--- | :---: | :---: |
| **PH2** | Nagłówki, autentykacja SPF/DKIM/DMARC, socjotechnika | 9 | 35 |
| **PH3** | Threat Intelligence (VirusTotal, URLhaus, MalwareBazaar) | 4 | 29 |
| **PH4** | Załączniki (python-magic, YARA, OOXML, filescan.io) | 0 | 14 |

## 4. Analiza False Positives (`ham` z wynikiem >= 30): 1

| Plik | Wynik | Werdykt | Uzasadnienie |
| :--- | :---: | :---: | :--- |
| `ham_31.json` | 50 | `SUSPICIOUS` | [PH.3] +35 pkt: VirusTotal: host legrandsaut.org oznaczony jako złośliwy przez 4 silniki; [PH.3] +15 pkt: VirusTotal: kategoria phishing/malware dla domeny (legrandsaut.org) |

## 5. Analiza False Negatives (`phishing` jako `BENIGN`, wynik < 30): 17

| Plik | Wynik | Temat | Uzasadnienie |
| :--- | :---: | :--- | :--- |
| `phish_09.json` | 10 | Your Neighbors Are Saving on Home Insurance – Join Them! | [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta crown.smarthouseer.co (malicious=1) |
| `phish_10.json` | 15 | Cloud Services Disabled — Immediate Action, Member #(PYS-282 | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (pilność/blokada) |
| `phish_13.json` | 25 | 150 free Chance! | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta touchdownelitein.com (malicious=1) |
| `phish_14.json` | 15 | Kostenlose IPTV-Testversion – Sofortiges Streamen auf jedem | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (pilność/blokada) |
| `phish_15.json` | 20 | 📈 Youre Entitled to a Refund: Dont Let It Slip Away! ⏰ | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.4] +15 pkt: YARA (low): dopasowano reguły Phish_PDF_External_Link_Annotation |
| `phish_16.json` | 0 | Join the NunaWave Movement for Better Health! | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `phish_18.json` | 0 | [username], Unlock Silky Smooth Skin with LaserAway ? | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `phish_19.json` | 15 | Sonderrabatt nur für Sie – Streamen Sie alles sofort | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus) |
| `phish_26.json` | 0 | Fw: I wish to aggressive talk:) My excellent Attractive. | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `phish_27.json` | 15 | Microsoft account unusual signin activity | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (pilność/blokada) |
| `phish_29.json` | 5 | Bom dia | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To |
| `phish_30.json` | 0 | Sketchfab is joining KitBash | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `phish_32.json` | 25 | Case Success: Your Assets Are Approved | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta generalpaulochagas.com.br (malicious=1) |
| `phish_33.json` | 15 | Promo Code#6748 +$1,000. | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus) |
| `phish_34.json` | 25 | Parabéns, um novo limite de crédito te espera(515). | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta wa.me (malicious=1) |
| `phish_38.json` | 15 | Fatura Porto Seguro - J93PRUC7 | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (płatność/faktura) |
| `phish_50.json` | 20 | RE: It's Annual Rewards Day ! | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus) |

## 6. Próbki `phishing` w strefie kwarantanny (`SUSPICIOUS`, 30–59): 12

| Plik | Wynik | Uzasadnienie |
| :--- | :---: | :--- |
| `phish_02.json` | 40 | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.3] +35 pkt: VirusTotal: host na01.safelinks.protection.outlook.com oznaczony jako złośliwy przez 2 silniki |
| `phish_07.json` | 40 | [PH.2] +20 pkt: Błąd autentykacji DKIM (fail); [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (pilność/blokada); [PH.3] +5 pkt: VirusTotal: host juliodedansk.icu oznaczony jako podejrzany (suspicious=2) |
| `phish_12.json` | 40 | [PH.2] +20 pkt: Błąd autentykacji SPF (fail); [PH.2] +20 pkt: Błąd polityki DMARC (fail) |
| `phish_23.json` | 30 | [PH.2] +20 pkt: Błąd polityki DMARC (fail); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta clicktime.symantec.com (malicious=1) |
| `phish_28.json` | 50 | [PH.3] +35 pkt: VirusTotal: host correios-rastreamentoseguro.com.ua oznaczony jako złośliwy przez 2 silniki; [PH.3] +15 pkt: VirusTotal: kategoria phishing/malware dla domeny (correios-rastreamentoseguro.com.ua) |
| `phish_31.json` | 45 | [PH.2] +20 pkt: Błąd autentykacji SPF (fail); [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta touchdownelitein.com (malicious=1) |
| `phish_36.json` | 45 | [PH.4] +45 pkt: YARA (high): dopasowano reguły Phish_PDF_Active_Actions |
| `phish_42.json` | 30 | [PH.4] +30 pkt: YARA (medium): dopasowano reguły Phish_Calendar_Invite_Phishing_Lure |
| `phish_43.json` | 50 | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (płatność/faktura); [PH.4] +35 pkt: OOXML: wykryto wskaźniki callback phishingu (TOAD) wewnątrz pliku .docx |
| `phish_45.json` | 50 | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (płatność/faktura); [PH.4] +35 pkt: OOXML: wykryto wskaźniki callback phishingu (TOAD) wewnątrz pliku .docx |
| `phish_46.json` | 50 | [PH.2] +20 pkt: Błąd polityki DMARC (fail); [PH.4] +30 pkt: YARA (medium): dopasowano reguły Phish_Calendar_Invite_Phishing_Lure |
| `phish_49.json` | 30 | [PH.4] +30 pkt: YARA (medium): dopasowano reguły Phish_Calendar_Invite_Phishing_Lure |
