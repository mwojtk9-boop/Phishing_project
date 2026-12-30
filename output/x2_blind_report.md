# Raport skuteczności silnika scoringowego (PH.5)

- **Data wygenerowania:** 2026-12-30 16:54 UTC
- **Liczba przeanalizowanych wiadomości:** 50
- **Progi decyzyjne:** `BENIGN` (0–29), `SUSPICIOUS` (30–59), `PHISHING` (60–100)

## 1. Rozkład werdyktów według etykiety bazowej (`ground_truth`)

| Klasa rzeczywista | Liczba | BENIGN | SUSPICIOUS | PHISHING |
| :--- | :---: | :---: | :---: | :---: |
| `ham` | 25 | 25 | 0 | 0 |
| `phishing` | 25 | 12 | 5 | 8 |

## 2. Metryki klasyfikacji i macierz pomyłek

| Tryb operacyjny | Próg | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Detekcja / kwarantanna** (`SUSPICIOUS` + `PHISHING`) | >= 30 | 13 | 0 | 25 | 12 | **100.0%** | **52.0%** | **68.4%** | 76.0% |
| **Automatyczna blokada** (tylko `PHISHING`) | >= 60 | 8 | 0 | 25 | 17 | **100.0%** | **32.0%** | **48.5%** | 66.0% |

## 3. Wkład poszczególnych warstw pipeline'u (liczba maili z punktami > 0)

| Warstwa | Opis | HAM (>0 pkt) | PHISHING (>0 pkt) |
| :--- | :--- | :---: | :---: |
| **PH2** | Nagłówki, autentykacja SPF/DKIM/DMARC, socjotechnika | 6 | 16 |
| **PH3** | Threat Intelligence (VirusTotal, URLhaus, MalwareBazaar) | 2 | 14 |
| **PH4** | Załączniki (python-magic, YARA, OOXML, filescan.io) | 0 | 0 |

## 4. Analiza False Positives (`ham` z wynikiem >= 30): 0

Brak fałszywych alarmów w zbiorze `ham`.

## 5. Analiza False Negatives (`phishing` jako `BENIGN`, wynik < 30): 12

| Plik | Wynik | Temat | Uzasadnienie |
| :--- | :---: | :--- | :--- |
| `blind_phish_04.json` | 20 | 🚀Jetzt einkaufen, nach Lieferung bezahlen | [PH.2] +20 pkt: Błąd polityki DMARC (fail) |
| `blind_phish_06.json` | 10 | Low Monthly Plans, Big Coverage | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.3] +5 pkt: VirusTotal: host newtrustbridg.bond oznaczony jako podejrzany (suspicious=2) |
| `blind_phish_07.json` | 20 | 400% Bonus bis zu 2.000€ + 145 Freispiele 🍁🔮 | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus) |
| `blind_phish_08.json` | 0 | ⚠️ Final Notice: Device Update Needed Immediately | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `blind_phish_09.json` | 0 | Seu pagamento foi processado. Pedido #784735181 | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `blind_phish_11.json` | 0 | Fw: haya) My fine Mr. Cool! Let's slimy speak. Wish to see m | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `blind_phish_19.json` | 10 | Recent Iedger breach | [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta manage.kmail-lists.com (malicious=1) |
| `blind_phish_20.json` | 20 | Final notice: garyb59@protonmail.com suspended! | [PH.2] +20 pkt: Błąd autentykacji SPF (fail) |
| `blind_phish_21.json` | 0 | ✔️  Naturlich abnehmen  ohne Diat - das  empfehlen die  Low | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `blind_phish_22.json` | 0 | 🎁 Dein Willkommensbonus wartet: 100% bis zu 500 € bei Howzit | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |
| `blind_phish_23.json` | 20 | Visez 20 % de rendement avec la crypto, dès 250 € d’investis | [PH.2] +20 pkt: Błąd autentykacji SPF (fail) |
| `blind_phish_25.json` | 0 | ⚠️ Billing Alert: Your default payment method failed for Nor | Brak wykrytych sygnałów ryzyka w warstwach PH.2–PH.4. |

## 6. Próbki `phishing` w strefie kwarantanny (`SUSPICIOUS`, 30–59): 5

| Plik | Wynik | Uzasadnienie |
| :--- | :---: | :--- |
| `blind_phish_05.json` | 30 | [PH.2] +20 pkt: Błąd polityki DMARC (fail); [PH.3] +10 pkt: VirusTotal: pojedyncza detekcja dla hosta manage.kmail-lists.com (malicious=1) |
| `blind_phish_16.json` | 40 | [PH.2] +20 pkt: Błąd autentykacji SPF (fail); [PH.2] +20 pkt: Błąd polityki DMARC (fail) |
| `blind_phish_17.json` | 55 | [PH.2] +20 pkt: Błąd autentykacji DKIM (fail); [PH.3] +35 pkt: VirusTotal: host is.gd oznaczony jako złośliwy przez 2 silniki |
| `blind_phish_18.json` | 50 | [PH.2] +15 pkt: Wzorce socjotechniki w temacie/treści (nagroda/bonus); [PH.3] +35 pkt: VirusTotal: host linyal.xyz oznaczony jako złośliwy przez 2 silniki |
| `blind_phish_24.json` | 40 | [PH.2] +5 pkt: Niezgodność domen nagłówków From i Reply-To; [PH.3] +35 pkt: VirusTotal: host na01.safelinks.protection.outlook.com oznaczony jako złośliwy przez 2 silniki |

## Porównanie: Zbiór główny (PH.6) vs Ślepy test (X.2)

Wszystkie wagi i progi PH.5 (`30` / `60`) pozostały zamrożone bez modyfikacji.

| Tryb operacyjny | Zbiór | N | TP | FP | TN | FN | Precision | Recall | F1-score | Accuracy |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Kwarantanna (`>= 30`) | PH.6 (główny) | 100 | 33 | 1 | 49 | 17 | **97.1%** | **66.0%** | **78.6%** | 82.0% |
| Kwarantanna (`>= 30`) | X.2 (ślepy) | 50 | 13 | 0 | 25 | 12 | **100.0%** | **52.0%** | **68.4%** | 76.0% |
| Automatyczna blokada (`>= 60`) | PH.6 (główny) | 100 | 21 | 0 | 50 | 29 | **100.0%** | **42.0%** | **59.2%** | 71.0% |
| Automatyczna blokada (`>= 60`) | X.2 (ślepy) | 50 | 8 | 0 | 25 | 17 | **100.0%** | **32.0%** | **48.5%** | 66.0% |
