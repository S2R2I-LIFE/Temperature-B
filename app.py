#!/usr/bin/env python3
import os
import re
import json
import glob
import time
import threading
import smtplib
import subprocess
import logging
from collections import deque
from functools import wraps
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage
from flask import Flask, render_template, jsonify, request, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(APP_DIR, 'config.json')
STATE_FILE  = os.path.join(APP_DIR, 'state.json')

DEFAULT_CONFIG = {
    "threshold": 30.0,
    "unit": "C",
    "alert_methods": [],
    "snmp": {
        "host": "192.168.1.1",
        "port": 162,
        "community": "public",
        "oid": "1.3.6.1.4.1.99999.1"
    },
    "email": {
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "username": "",
        "password": "",
        "from_addr": "",
        "to_addr": "",
        "use_tls": True
    },
    "poll_interval": 60,
    "alert_message": "",
    "alert_cooldown_mins": 30,
    "ui_password_hash": "",
    "secret_key": ""
}

DEFAULT_STATE = {
    "alert_fired": False,
    "last_temp_c": None,
    "last_temp_f": None,
    "last_read": None,
    "last_alert_time": None
}

_lock    = threading.Lock()
_history = deque(maxlen=1440)

# ── Brute-force protection ────────────────────────────────────────────────────
_login_attempts = {}
_login_lock     = threading.Lock()
_MAX_ATTEMPTS   = 5
_LOCKOUT_SECS   = 900

def _check_lockout(ip):
    with _login_lock:
        rec = _login_attempts.get(ip)
        if not rec:
            return False
        if rec.get('lockout_until', 0) > time.time():
            return True
        if rec.get('lockout_until', 0) and rec['lockout_until'] <= time.time():
            del _login_attempts[ip]
        return False

def _record_failure(ip):
    with _login_lock:
        rec = _login_attempts.setdefault(ip, {'count': 0, 'lockout_until': 0})
        rec['count'] += 1
        if rec['count'] >= _MAX_ATTEMPTS:
            rec['lockout_until'] = time.time() + _LOCKOUT_SECS
            logging.warning(f'Login lockout: {ip}')

def _clear_failures(ip):
    with _login_lock:
        _login_attempts.pop(ip, None)

# ── Input validation ──────────────────────────────────────────────────────────
_RE_OID       = re.compile(r'^[\d.]+$')
_RE_COMMUNITY = re.compile(r'^[A-Za-z0-9_\-]{1,64}$')
_RE_HOSTNAME  = re.compile(r'^[A-Za-z0-9.\-]{1,253}$')
_RE_EMAIL     = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

def _validate_config(data):
    threshold = data.get('threshold')
    if not isinstance(threshold, (int, float)) or not (-100 <= threshold <= 300):
        return 'threshold must be a number between -100 and 300'
    unit = data.get('unit')
    if unit not in ('C', 'F'):
        return 'unit must be C or F'
    interval = data.get('poll_interval')
    if not isinstance(interval, int) or not (5 <= interval <= 3600):
        return 'poll_interval must be an integer between 5 and 3600'
    methods = data.get('alert_methods', [])
    if not isinstance(methods, list) or not all(m in ('email', 'snmp') for m in methods):
        return 'alert_methods must be a list of "email" and/or "snmp"'
    snmp = data.get('snmp', {})
    if snmp:
        if not _RE_HOSTNAME.match(str(snmp.get('host', ''))):
            return 'SNMP host contains invalid characters'
        port = snmp.get('port', 162)
        if not isinstance(port, int) or not (1 <= port <= 65535):
            return 'SNMP port must be 1-65535'
        if not _RE_OID.match(str(snmp.get('oid', ''))):
            return 'SNMP OID must contain only digits and dots'
        if not _RE_COMMUNITY.match(str(snmp.get('community', 'public'))):
            return 'SNMP community contains invalid characters'
    em = data.get('email', {})
    if em:
        smtp_port = em.get('smtp_port', 587)
        if not isinstance(smtp_port, int) or not (1 <= smtp_port <= 65535):
            return 'SMTP port must be 1-65535'
        for addr in [a.strip() for a in str(em.get('to_addr', '')).split(',') if a.strip()]:
            if not _RE_EMAIL.match(addr):
                return f'Invalid recipient address: {addr}'
    return None

# ── Filesystem helpers ────────────────────────────────────────────────────────
def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return dict(default)

def save_json(path, data):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)

# ── Sensor ────────────────────────────────────────────────────────────────────
def read_temp_c():
    try:
        base    = '/sys/bus/w1/devices/'
        folders = glob.glob(base + '28-*')
        if not folders:
            return None
        device_dir  = os.path.realpath(folders[0])
        sensor_path = os.path.join(device_dir, "w1_slave")
        if not device_dir.startswith("/sys/"):
            return None
        with open(sensor_path) as f:
            lines = f.readlines()
        if lines[0].strip()[-3:] != 'YES':
            return None
        pos = lines[1].find('t=')
        if pos == -1:
            return None
        return float(lines[1][pos + 2:]) / 1000.0
    except Exception:
        return None

# ── Alerting ──────────────────────────────────────────────────────────────────
def send_snmp_trap(cfg, temp, unit):
    snmp = cfg['snmp']
    if not _RE_OID.match(str(snmp.get('oid', ''))):
        logging.error('SNMP trap aborted: invalid OID')
        return False
    if not _RE_COMMUNITY.match(str(snmp.get('community', ''))):
        logging.error('SNMP trap aborted: invalid community')
        return False
    if not _RE_HOSTNAME.match(str(snmp.get('host', ''))):
        logging.error('SNMP trap aborted: invalid host')
        return False
    msg = f"Temperature-B alert: {temp:.1f}{unit} exceeded threshold {cfg['threshold']:.1f}{unit}"
    try:
        subprocess.run([
            'snmptrap', '-v', '2c', '-c', str(snmp['community']),
            f"udp:{snmp['host']}:{int(snmp['port'])}",
            '', str(snmp['oid']),
            str(snmp['oid']) + '.0', 's', msg
        ], timeout=10, check=True, capture_output=True)
        logging.info('SNMP trap sent')
        return True
    except Exception as e:
        logging.error(f'SNMP trap failed: {e}')
        return False

def _render_chart_png(history, threshold, unit):
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        import matplotlib.dates as mdates
        from datetime import datetime
        import io
        pts = list(history)[-120:]
        if not pts:
            return None
        times = [datetime.fromisoformat(p['ts']) for p in pts]
        temps = [p['f'] if unit == 'F' else p['c'] for p in pts]
        label = '°F' if unit == 'F' else '°C'
        fig, ax = plt.subplots(figsize=(8, 3), dpi=100)
        ax.plot(times, temps, color='#e05c3a', linewidth=1.5)
        ax.axhline(threshold, color='#cc0000', linestyle='--', linewidth=1,
                   label=f'Threshold {threshold:.1f}{label}')
        ax.set_ylabel(f'Temp ({label})')
        ax.set_title('Temperature History')
        ax.xaxis.set_major_formatter(mdates.DateFormatter('%H:%M'))
        ax.legend(fontsize=8)
        fig.tight_layout()
        buf = io.BytesIO()
        fig.savefig(buf, format='png')
        plt.close(fig)
        buf.seek(0)
        return buf.read()
    except Exception:
        return None

def send_email_alert(cfg, temp_c, temp_f, unit):
    em = cfg.get('email', {})
    if not em.get('smtp_host') or not em.get('to_addr'):
        logging.warning('Email alert skipped: SMTP not configured')
        return False
    to_addrs = [a.strip() for a in str(em['to_addr']).split(',') if a.strip()]
    threshold = float(cfg.get('threshold', 30.0))
    custom_msg = cfg.get('alert_message', '')
    if custom_msg:
        try:
            body = custom_msg.format(temp_c=f"{temp_c:.1f}", temp_f=f"{temp_f:.1f}", threshold=f"{threshold:.1f}") + "\n\n"
        except Exception:
            body = custom_msg + "\n\n"
    else:
        body = (
            f"Temperature alert triggered.\n\n"
            f"Current: {temp_c:.1f}°C / {temp_f:.1f}°F\n"
            f"Threshold: {threshold:.1f}{'°F' if unit == 'F' else '°C'}\n\n"
            f"See attached chart for recent trend.\n"
        )
    chart_png = _render_chart_png(_history, threshold, unit)
    subject   = f"[TempStation] Alert: {temp_c:.1f}°C / {temp_f:.1f}°F"
    from_addr = em.get('from_addr') or em.get('username', 'temperature-b@localhost')
    try:
        if em.get('use_tls', True):
            s = smtplib.SMTP(em['smtp_host'], int(em['smtp_port']))
            s.starttls()
        else:
            s = smtplib.SMTP_SSL(em['smtp_host'], int(em['smtp_port']))
        if em.get('username'):
            s.login(em['username'], em['password'])
        sent = 0
        for addr in to_addrs:
            if chart_png:
                m = MIMEMultipart()
                m.attach(MIMEText(body))
                img = MIMEImage(chart_png, name='temperature_chart.png')
                img.add_header('Content-Disposition', 'attachment', filename='temperature_chart.png')
                m.attach(img)
            else:
                m = MIMEMultipart()
                m.attach(MIMEText(body))
            m['Subject'] = subject
            m['From']    = from_addr
            m['To']      = addr
            s.sendmail(from_addr, [addr], m.as_string())
            sent += 1
        s.quit()
        logging.info(f'Email alert sent to {sent} recipient(s)')
        return True
    except Exception as e:
        logging.error(f'Email alert failed: {e}')
        return False

def fire_alerts(cfg, temp):
    unit = cfg.get('unit', 'C')
    temp_c = temp if unit == 'C' else (temp - 32) * 5 / 9
    temp_f = temp if unit == 'F' else temp * 9 / 5 + 32
    for method in cfg.get('alert_methods', []):
        if method == 'snmp':
            send_snmp_trap(cfg, temp, unit)
        elif method == 'email':
            send_email_alert(cfg, temp_c, temp_f, unit)

# ── Monitor thread ────────────────────────────────────────────────────────────
def monitor_loop():
    while True:
        try:
            cfg      = load_json(CONFIG_FILE, DEFAULT_CONFIG)
            interval = max(5, int(cfg.get('poll_interval', 60)))
            temp_c   = read_temp_c()
            if temp_c is not None:
                temp_f       = temp_c * 9 / 5 + 32
                unit         = cfg.get('unit', 'C')
                display_temp = temp_f if unit == 'F' else temp_c
                threshold    = float(cfg.get('threshold', 30.0))
                _history.append({
                    'ts':    time.strftime('%Y-%m-%dT%H:%M:%S'),
                    'epoch': time.time(),
                    'c':     round(temp_c, 2),
                    'f':     round(temp_f, 2)
                })
                with _lock:
                    state              = load_json(STATE_FILE, DEFAULT_STATE)
                    state['last_temp_c'] = round(temp_c, 2)
                    state['last_temp_f'] = round(temp_f, 2)
                    state['last_read']   = time.strftime('%Y-%m-%d %H:%M:%S')
                    cooldown_secs = float(cfg.get('alert_cooldown_mins', 30)) * 60
                    last_alert    = state.get('last_alert_time') or 0
                    cooldown_ok   = (time.time() - last_alert) >= cooldown_secs
                    if display_temp >= threshold and (not state.get('alert_fired') or cooldown_ok):
                        fire_alerts(cfg, display_temp)
                        state['alert_fired']    = True
                        state['last_alert_time'] = time.time()
                        logging.info(f'Alert fired at {display_temp:.1f}{unit}')
                    elif display_temp < (threshold - 2) and state.get('alert_fired'):
                        state['alert_fired'] = False
                        logging.info('Temperature dropped below threshold — alert auto-reset')
                    save_json(STATE_FILE, state)
        except Exception as e:
            logging.error(f'Monitor error: {e}')
        time.sleep(interval)

# ── Flask app ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config.update(
    SESSION_COOKIE_HTTPONLY = True,
    SESSION_COOKIE_SAMESITE = 'Lax',
    SESSION_COOKIE_SECURE   = False,
)

@app.after_request
def set_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options']        = 'DENY'
    resp.headers['Referrer-Policy']        = 'same-origin'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self' https://cdn.jsdelivr.net;"
    )
    return resp

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
        if not cfg.get('ui_password_hash'):
            return redirect(url_for('setup'))
        if not session.get('authenticated'):
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def api_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
        if not cfg.get('ui_password_hash'):
            return jsonify({'error': 'setup_required'}), 403
        if not session.get('authenticated'):
            return jsonify({'error': 'unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated

# ── Auth routes ───────────────────────────────────────────────────────────────
@app.route('/setup', methods=['GET', 'POST'])
def setup():
    cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    if cfg.get('ui_password_hash'):
        return redirect(url_for('index'))
    error = None
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm', '')
        if len(password) < 8:
            error = 'Password must be at least 8 characters.'
        elif password != confirm:
            error = 'Passwords do not match.'
        else:
            with _lock:
                cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
                cfg['ui_password_hash'] = generate_password_hash(password)
                save_json(CONFIG_FILE, cfg)
            session['authenticated'] = True
            return redirect(url_for('index'))
    return render_template('setup.html', error=error)

@app.route('/login', methods=['GET', 'POST'])
def login():
    cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    if not cfg.get('ui_password_hash'):
        return redirect(url_for('setup'))
    if session.get('authenticated'):
        return redirect(url_for('index'))
    error = None
    if request.method == 'POST':
        ip = request.remote_addr
        if _check_lockout(ip):
            error = 'Too many failed attempts. Try again in 15 minutes.'
        else:
            password = request.form.get('password', '')
            if check_password_hash(cfg['ui_password_hash'], password):
                _clear_failures(ip)
                session['authenticated'] = True
                return redirect(url_for('index'))
            _record_failure(ip)
            error = 'Incorrect password.'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ── Page routes ───────────────────────────────────────────────────────────────
@app.route('/')
@login_required
def index():
    return render_template('index.html')

@app.route('/docs')
def docs():
    return render_template('docs.html')

# ── API ───────────────────────────────────────────────────────────────────────
def _fmt_ts(epoch):
    if not epoch:
        return None
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(epoch))

@app.route('/api/status')
@api_login_required
def api_status():
    state = load_json(STATE_FILE, DEFAULT_STATE)
    cfg   = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    out   = dict(state)
    out['last_alert_time_fmt'] = _fmt_ts(state.get('last_alert_time'))
    out['alert_cooldown_mins'] = cfg.get('alert_cooldown_mins', 30)
    return jsonify(out)

@app.route('/api/history')
@api_login_required
def api_history():
    window  = request.args.get('window', '1h')
    minutes = {'1h': 60, '6h': 360, '12h': 720, '24h': 1440}.get(window, 60)
    cutoff  = time.time() - minutes * 60
    result  = [e for e in _history if e['epoch'] >= cutoff]
    return jsonify(result)

@app.route('/api/config', methods=['GET'])
@api_login_required
def api_get_config():
    cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    if cfg.get('email', {}).get('password'):
        cfg['email']['password'] = '••••••••'
    cfg.pop('ui_password_hash', None)
    cfg.pop('secret_key', None)
    return jsonify(cfg)

@app.route('/api/config', methods=['POST'])
@api_login_required
def api_save_config():
    data = request.get_json(force=True)
    if data is None:
        return jsonify({'ok': False, 'error': 'Invalid JSON'}), 400
    err = _validate_config(data)
    if err:
        return jsonify({'ok': False, 'error': err}), 400
    with _lock:
        cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
        for key in ('threshold', 'unit', 'alert_methods', 'poll_interval', 'alert_message', 'alert_cooldown_mins'):
            if key in data:
                cfg[key] = data[key]
        if 'snmp' in data:
            cfg.setdefault('snmp', {}).update(data['snmp'])
        if 'email' in data:
            for k, v in data['email'].items():
                if k == 'password' and v == '••••••••':
                    continue
                cfg.setdefault('email', {})[k] = v
        save_json(CONFIG_FILE, cfg)
    return jsonify({'ok': True})

@app.route('/api/reset-alert', methods=['POST'])
@api_login_required
def api_reset_alert():
    with _lock:
        state = load_json(STATE_FILE, DEFAULT_STATE)
        state['alert_fired']    = False
        state['last_alert_time'] = time.time()
        save_json(STATE_FILE, state)
    return jsonify({'ok': True})

@app.route('/api/change-password', methods=['POST'])
@api_login_required
def api_change_password():
    data    = request.get_json(force=True)
    current = data.get('current', '')
    new_pw  = data.get('new_password', '')
    confirm = data.get('confirm', '')
    cfg     = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    if not check_password_hash(cfg.get('ui_password_hash', ''), current):
        return jsonify({'ok': False, 'error': 'Current password is incorrect.'}), 403
    if len(new_pw) < 8:
        return jsonify({'ok': False, 'error': 'Password must be at least 8 characters.'}), 400
    if new_pw != confirm:
        return jsonify({'ok': False, 'error': 'Passwords do not match.'}), 400
    with _lock:
        cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
        cfg['ui_password_hash'] = generate_password_hash(new_pw)
        save_json(CONFIG_FILE, cfg)
    return jsonify({'ok': True})

@app.route('/docs')
def docs():
    return render_template('docs.html')


# ── Entry point ───────────────────────────────────────────────────────────────
if __name__ == '__main__':
    if not os.path.exists(CONFIG_FILE):
        save_json(CONFIG_FILE, dict(DEFAULT_CONFIG))
    if not os.path.exists(STATE_FILE):
        save_json(STATE_FILE, dict(DEFAULT_STATE))
    cfg = load_json(CONFIG_FILE, DEFAULT_CONFIG)
    if not cfg.get('secret_key'):
        cfg['secret_key'] = os.urandom(32).hex()
        save_json(CONFIG_FILE, cfg)
    app.secret_key = cfg['secret_key']
    t = threading.Thread(target=monitor_loop, daemon=True)
    t.start()
    app.run(host='0.0.0.0', port=8080, debug=False)
