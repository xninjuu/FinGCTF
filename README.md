# FinGCTF Ermittlungsdashboard

## Funktionen
- Ermittlungsdashboard mit SQLite-Datenbank
- Whois-Abfrage über Port 43
- Quellenüberprüfung und Cross-Source-Validierung
- Verwaltung importierter Scan-Ergebnisse inkl. übersprungener Ports
- IP-Geolokalisierung und Live-Map
- CSV-Extraktion aller Informationen
- Log-Protokolle in Datei und Datenbank
- SHA256-basierte Zugriffskontrolle für externe API-Zugriffe

## Start
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## Externer Zugriffsschutz
Setze ein Secret für Fremdzugriff:
```bash
export EXTERNAL_ACCESS_SECRET='mein-secret'
```

Berechne den Hash und setze ihn als Header `X-Access-Hash` bei `/api/investigation/<id>`.

## Hinweise
- Das Dashboard führt keine Portscans selbst aus. Scan-Daten werden aus realen Ergebnissen importiert.
- Keine Dummy-Daten werden erzeugt.
