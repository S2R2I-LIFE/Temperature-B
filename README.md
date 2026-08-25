# Tem-pi-B

DS18B20 temperature monitor with web dashboard, alerting (SNMP + email), and brute-force-protected auth. Runs on DietPi/Raspberry Pi.

## Features

- Live temperature dashboard (°C / °F / both)
- 1h / 6h / 12h / 24h history chart
- Configurable threshold alerts
- SNMP trap support
- SMTP email alerts with chart attachment
- Brute-force login protection (5 attempts → 15-min lockout)
- Light / dark theme toggle
- Public function reference at `/docs`

## Display modes

The dashboard supports three reporting modes, chosen via buttons on the probe card:

- **°C** — probe and chart show Celsius only
- **°F** — probe and chart show Fahrenheit only (default)
- **°C + °F** — probe shows both readings; chart uses dual y-axes

Your choice is remembered in the browser's local storage.

## Deploying to a Raspberry Pi

A helper script packages the project into a self-contained install script:

```bash
# creates install-on-pi.sh
./build-pi-update.sh
```
Just in case you need it:
```bash
# you can use base 64 to move the files to the pi
cat install-on-pi.sh | base64
```

On the Pi, run as root:

```bash
sudo bash install-on-pi.sh
```

The install script backs up the existing `/opt/tempstation`, preserves `config.json` and `state.json`, and restarts the `tempstation` service.

## Requirements

- Raspberry Pi 3 model B or above
- DS18B20 temperature monitor
- Python 3.9+
- `flask`, `werkzeug`
- `matplotlib` (optional, enables chart attachments in email alerts)
- `snmptrap` CLI (optional, enables SNMP trap alerts)

## Installation

```bash
git clone https://github.com/S2R2I-LIFE/tempstation.git
cd tempstation
pip install -r requirements.txt
cp config.example.json config.json
# Edit config.json with your credentials
python3 app.py
```

## Configuration

Edit `config.json` (excluded from git — never commit this file):

| Key | Description |
|---|---|
| `threshold` | Alert temperature (°F) |
| `unit` | Always `"F"` |
| `poll_interval` | Sensor poll interval in seconds (5–3600) |
| `alert_cooldown_mins` | Min minutes between repeated alerts |
| `alert_methods` | List of `"email"` and/or `"snmp"` |
| `email.*` | SMTP credentials and recipient(s) |
| `snmp.*` | SNMP host, port, community, OID |

## Running with systemd

```bash
sudo cp tempstation.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tempstation
sudo journalctl -u tempstation -f
```

## Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/` | Required | Main dashboard |
| GET | `/docs` | Public | Function reference |
| GET/POST | `/login` | — | Login |
| GET/POST | `/setup` | — | First-run password setup |
| GET | `/logout` | — | Sign out |
| GET | `/api/status` | Required | Current temp + alert state |
| GET | `/api/history` | Required | History readings (`?window=1h\|6h\|12h\|24h`) |
| GET | `/api/config` | Required | Get config (password redacted) |
| POST | `/api/config` | Required | Save config |
| POST | `/api/reset-alert` | Required | Manually reset alert state |
| POST | `/api/change-password` | Required | Change UI password |

## License

MIT
