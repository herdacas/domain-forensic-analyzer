# Project Radar — Konzept & Umsetzungsplan (Basisstruktur)

Status: Konzept / v0.1 — Basisstruktur aus Idee, Konzeption und Umsetzungsplan.
Nächster Schritt: Freigabe der offenen Punkte (Abschnitt 7), dann MVP-Umsetzung (Phase 1).

---

## 1. Projektidee

**Project Radar** ist ein News-Feed auf Telegram-Basis, der eine beobachtete Domain (bzw. Plattform)
regelmäßig mit dem [Domain-Forensic-Analyzer](../README.md) analysiert und Änderungen als
Feed-Nachrichten ausgibt.

Kernfrage an den Kunden: *„Ist die Plattform, auf der ich bin, sicher? Sind die
Infrastrukturänderungen zu meinem Guten?“*

Beispiel: Ein angekündigtes Update mit angekündigter Downtime. Messungen am Montag, Dienstag,
Mittwoch und am Wochenende sollen belegen (oder widerlegen), ob das angekündigte Update anhand
der Infrastrukturdaten tatsächlich stattgefunden hat.

Neben den Metadaten-Scans wird die Attack Surface zusätzlich mit einem zweiten Tool
([reconsuite](https://github.com/herdacas/reconsuite) — agentenbasiertes Recon- &
Vulnerability-Assessment) gescannt.

---

## 2. Nutzerreise (User Interface)

```
Landingpage (nur Info: worum geht es bei dem Projekt — KEIN Registrier-Button)
        │  Einladungslink auf der Web-Oberfläche
        ▼
Telegram-Gruppe (News-Feed)  ← Beitritt per Einladungslink
        │
        ▼
Regelmäßige Feed-Posts + getriggerte Benachrichtigungen + Wochenbericht
```

- **Landingpage:** statisch, reines Projekt-Info. Keine Registrierung, keine Formulare.
- **Einladung:** Link auf der Landingpage → Telegram-Gruppe (Weiterleitung/Deep-Link).
- **Admin:** separates, minimales Admin-UI (Web oder Bot-Command), über das eigene/manual
  Findings eingegeben werden können.

---

## 3. Systemarchitektur (Lokaler Server / Ubuntu-Host)

```
┌──────────────────────── Project Radar (lokaler Server) ─────────────────────────┐
│                                                                                  │
│  Scheduler (cron / systemd-timer, 3× pro Woche)                                  │
│     │                                                                            │
│     ▼                                                                            │
│  Scanner-Wrapper                                                                 │
│     ├─ Domain-Forensic-Analyzer:  python3 run.py <domain>  → reports/*.json     │
│     └─ Attack Surface:             reconsuite (subfinder/nuclei/httpx/...)       │
│     │                                                                            │
│     ▼                                                                            │
│  Diff-Engine: Vergleich mit Baseline → Findings                                  │
│     │  (Finding-Definition + Ampelradar: low / medium / high / critical)         │
│     ▼                                                                            │
│  Mistral API (Background, vorhandenes API-Guthaben)                              │
│     ├─ Agent 1 „Verifizierer": Tool-Daten gegen Quellen querprüfen              │
│     └─ Agent 2 „Berichtautor": Telegram-Format + Wochenbericht                  │
│     │                                                                            │
│     ▼                                                                            │
│  Telegram-Bot → News-Feed in der Gruppe + Benachrichtigung bei Trigger           │
│                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────┘
```

**Datenhaltung (Ebenen):**

| Ebene | Inhalt | Quelle |
|-------|--------|--------|
| Messungen / Infrastrukturdaten | JSON-Reports der Scans (Baseline + Folgescans) | Domain-Forensic-Analyzer, reconsuite |
| Findings | bewertete Änderungen (Ampelradar) | Diff-Engine + manuelle Admin-Findings |
| Threat Intelligence | VT / AbuseIPDB / SecurityTrails / OTX u. a. | Analyzer-Reports + reconsuite |
| News | fertige Feed-Posts & Berichte | Agent 2 (Mistral API) |
| Knowledge Base | Scam-Muster, Vergleichsprojekte | Skills-/Knowledge-Datenbank, wird vom LLM zur Scam-Ähnlichkeitsprüfung genutzt |

---

## 4. Scan-Rhythmus & Finding-Logik

- **Baseline:** erster Scan legt den Referenzzustand fest.
- **Regelmäßige Scans:** 3× pro Woche (z. B. Mo / Mi / Sa) — konkreter Rhythmus noch zu definieren.
- **Finding = definierte Abweichung** vom Baseline- bzw. Vorwochenzustand, z. B.:
  - IP-/ASN-/Hosting-Wechsel, Nameserver-/MX-Migration
  - Zertifikatswechsel (Issuer, SANs, Ablauf)
  - DNS-Änderungen (SPF/DMARC/DKIM/DNSSEC)
  - CDN/WAF-Wechsel, neue offene Ports/Services (reconsuite)
  - Reputations-/Threat-Intel-Änderungen
- **Ampelradar:** jedes Finding wird als low / medium / high / critical bewertet.
  - **low:** automatisierter LLM-Bericht im Hintergrund, Feed-Post ohne Push.
  - **medium/high/critical:** Feed-Post + definierte Benachrichtigung (Push) in der Telegram-Gruppe.
- **Update-Nachweis:** bei angekündigten Wartungen werden die Scans vor/nach dem Fenster
  gezielt ausgewertet und vom Verifizierer-Agenten gegen die Ankündigung geprüft.

---

## 5. Agenten-Pipeline (Mistral API im Background)

1. **Agent 1 — Verifizierer:** nimmt die Rohdaten der Tools (JSON-Reports, reconsuite-Output),
   verifiziert sie (Plausibilität, Quellenabgleich, Dubletten, Fehlalarme) und gibt ein
   strukturiertes, verifiziertes Finding-Set aus.
2. **Agent 2 — Berichtautor:** erstellt daraus
   - den **Feed-Post** im Telegram-Format (kurz, mit Ampel-Emoji 🟢🟡🟠🔴) und
   - den **Wochenbericht** im gewünschten Umfang/Format.
3. **Scam-Prüfung:** LLM vergleicht Befunde mit angehängter Knowledge Base (bekannte
   Scam-Projekte/Muster) und markiert Ähnlichkeiten.

---

## 6. Admin-UI (Minimalversion)

- Liste beobachteter Projekte/Domains
- Manuelles Finding eingeben (Text, Schwere, Quelle) → fließt in Diff/Auswertung ein
- Scan manuell auslösen, Baseline neu setzen
- Schwellenwerte der Ampel konfigurieren

---

## 7. Offene Punkte (noch zu definieren)

1. Konkreter Benachrichtigungs-Rhythmus: bei welchem Ampel-Level Push, bei welchem nur Feed?
2. Umfang und Abstand der Benachrichtigungen pro beobachtetem Projekt.
3. Format des Wochenberichts (Länge, Abschnitte, Sprache).
4. Exakte Finding-Definition (welche Felder des JSON-Reports gelten als relevant).
5. Telegram-Gruppenverwaltung: ein Feed pro Projekt oder eine zentrale Gruppe?

---

## 8. Umsetzungsplan

| Phase | Inhalt | Ergebnis |
|-------|--------|----------|
| **1 — MVP Newsfeed** | Scheduler + Wrapper um `run.py`, Baseline-Scan, Diff gegen Baseline, Telegram-Bot postet erste „News“ | Laufender Feed mit Baseline-Post |
| **2 — Ampel & Trigger** | Finding-Definition, Ampelradar, Benachrichtigungslogik, Agent 1 (Verifizierung) via Mistral API | Getriggerte Posts bei Findings |
| **3 — Berichte** | Agent 2: Telegram-Format + Wochenbericht, Admin-UI für manuelle Findings | Wochenbericht im Feed |
| **4 — Attack Surface** | reconsuite als zweites Tool anbinden, Ergebnisse in Diff/Auswertung integrieren | Erweiterte Findings |
| **5 — Landingpage & Einladung** | Statische Landingpage (Info only) + Einladungslink zur Telegram-Gruppe | Öffentlicher Einstieg |
| **6 — Scam-Knowledge** | Knowledge Base anhängen, Scam-Ähnlichkeitsprüfung durch LLM | LLM-geprüfte Einordnung |

**Tech-Stack (Vorschlag):** Python 3.11+ auf dem Ubuntu-Server, cron/systemd-timer,
Domain-Forensic-Analyzer + reconsuite als Scanner, Mistral API (bestehendes Guthaben) für die
Agenten, Telegram Bot API für den Feed, statisches HTML für die Landingpage.

---

## 9. Betrieb & Sicherheit

- `reports/` des Analyzers enthält sensible Daten (Registrant, eigene externe IP) — lokal
  halten, nicht in den Feed oder ins Repo (siehe [SECURITY.md](../SECURITY.md) OPSEC-Modell).
- Mistral-API-Key und Telegram-Bot-Token als Umgebungsvariablen/Secret-Store, nie im Code.
- Scans nur gegen autorisierte/beobachtete Ziele; OPSEC des Analyzers beachten.
