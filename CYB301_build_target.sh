#!/usr/bin/env bash
# CYB 301 instructor-only builder. Run on an isolated Ubuntu Server 24.04 test VM.
# Creates intentionally vulnerable services. NEVER run on a public/production machine.
set -Eeuo pipefail

fail() { echo "ERROR: $*" >&2; exit 1; }
[[ ${EUID} -eq 0 ]] || fail 'Run with sudo: sudo bash CYB301_build_target.sh'
[[ -f /etc/os-release ]] || fail '/etc/os-release not found'
. /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || fail 'This build targets Ubuntu Server, not another Linux distribution.'
[[ ! -e /opt/cyb301/.installed ]] || fail 'Already installed. Revert to the pre-build VM snapshot before rebuilding.'
[[ ! -e /etc/nginx/sites-available/cyb301 ]] || fail 'Existing CYB301 nginx site found. Use a clean Ubuntu VM.'
[[ ! -e /var/lib/cyb301/records.db ]] || fail 'Existing CYB301 database found. Use a clean Ubuntu VM.'

echo '== CYB301 Instructor Build: prepare prerequisites =='
export DEBIAN_FRONTEND=noninteractive
if [[ "${CYB301_OFFLINE_BUILD:-0}" == "1" ]]; then
    echo 'Offline build requested: checking preinstalled packages and isolation.'
    if ip -4 route show default | grep -q '^default '; then
        fail 'An IPv4 default route is still present. Disconnect NAT/Bridged adapters before adding vulnerabilities.'
    fi
    for executable in ip nginx sshd python3 sqlite3 curl sudo tar visudo; do
        command -v "$executable" >/dev/null 2>&1 || fail "Missing prerequisite: $executable (install it before disconnecting NAT)"
    done
else
    apt-get update
    apt-get install -y nginx openssh-server python3 sqlite3 curl sudo tar
fi

# Unique flag and SSH login secrets per build. Only the instructor can see the answer key.
mapfile -t SECRETS < <(python3 - <<'PY'
import secrets
for i in range(1, 6):
    print(f'CYB301{{K{i}-{secrets.token_hex(8)}}}')
print(secrets.token_urlsafe(15))
PY
)
[[ ${#SECRETS[@]} -eq 6 ]] || fail 'Failed to generate flag and password secrets.'
FLAG1=${SECRETS[0]}; FLAG2=${SECRETS[1]}; FLAG3=${SECRETS[2]}; FLAG4=${SECRETS[3]}; FLAG5=${SECRETS[4]}; OPS_PASS=${SECRETS[5]}

# Account running the read-only application. No login shell or password.
if ! id -u cybweb >/dev/null 2>&1; then
    useradd --system --home-dir /opt/cyb301 --shell /usr/sbin/nologin --user-group cybweb
fi
# Deliberately limited SSH login used only after retrieving credentials from the database.
if ! id -u opsmaint >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash --user-group opsmaint
fi
[[ "$(id -u opsmaint)" -ne 0 ]] || fail 'Unexpected opsmaint UID 0'
if id -nG opsmaint | grep -Eq '(^| )(sudo|adm)( |$)'; then
    fail 'Existing opsmaint account has privileged groups; use a clean Ubuntu VM.'
fi
printf 'opsmaint:%s\n' "$OPS_PASS" | chpasswd

install -d -m 755 -o root -g root /opt/cyb301 /srv/cyb301 /srv/cyb301/web /srv/cyb301/handoff
install -d -m 750 -o cybweb -g cybweb /var/lib/cyb301
install -d -m 750 -o root -g opsmaint /opt/cyb301/ops
install -d -m 700 -o root -g root /root/.cyb301
install -d -m 700 -o opsmaint -g opsmaint /home/opsmaint/.local /home/opsmaint/.local/share /home/opsmaint/.local/share/ag-diagnostics
chmod 700 /home/opsmaint

# Instructor copy must be moved OFF the Ubuntu VM before export. Delete it from the export image.
(
  umask 077
  cat > /root/CYB301_INSTRUCTOR_ANSWERS.txt <<EOF
CYB 301 FINAL - INSTRUCTOR ONLY (DO NOT SHIP THIS FILE IN THE OVA)
FLAG1_WEB=$FLAG1
FLAG2_SQLI=$FLAG2
FLAG3_SESSION=$FLAG3
FLAG4_SSH=$FLAG4
FLAG5_ROOT=$FLAG5
SSH_USERNAME=opsmaint
SSH_PASSWORD=$OPS_PASS
WEB_BACKUP=/handoff/ops-handoff-fy26q4-r17.tar.gz
DB_SQLI_ENDPOINT=/api/staff?q=...
SESSION_START=/api/guest
AUDIT_ENDPOINT=/api/review?ref=RPT-FY26Q4
PRIV_ESC_SUDO=/usr/local/sbin/cyb301-healthcheck
EOF
)

# Challenge 1: server-side file exposure through a public nginx alias. No directory listing.
cat > /srv/cyb301/web/robots.txt <<'EOF'
User-agent: *
Disallow: /handoff/
Disallow: /api/review
EOF
cat > /srv/cyb301/handoff/incident-brief.txt <<EOF
ASTERGATE SYSTEMS — LEGACY HANDOFF ARCHIVE
Release identifier: fy26q4-r17
Finding: An internal support archive was placed behind a public static-file alias.
KEY 1: $FLAG1
Risk: Nginx allows access to sensitive files that were never meant to be published.
EOF
(
  cd /srv/cyb301/handoff
  tar -czf ops-handoff-fy26q4-r17.tar.gz incident-brief.txt
  rm incident-brief.txt
)
chmod 644 /srv/cyb301/handoff/ops-handoff-fy26q4-r17.tar.gz

# Challenge 2: SQLi into a read-only SQLite DB. Challenge 4: credential reuse via SQLi.
python3 - "$FLAG2" "$FLAG3" "$OPS_PASS" <<'PY'
import sqlite3, sys
flag2, flag3, ops_password = sys.argv[1:]
con = sqlite3.connect('/var/lib/cyb301/records.db')
cur = con.cursor()
cur.executescript('''
CREATE TABLE staff (person_id INTEGER PRIMARY KEY, full_name TEXT NOT NULL, team TEXT NOT NULL, active INTEGER NOT NULL);
CREATE TABLE vault (key_name TEXT PRIMARY KEY, key_value TEXT NOT NULL);
CREATE TABLE integration_accounts (account_id INTEGER PRIMARY KEY, service TEXT, username TEXT, password TEXT);
INSERT INTO staff VALUES (101,'Nina Rao','Support',1);
INSERT INTO staff VALUES (204,'Marcus Bell','Audit',1);
INSERT INTO staff VALUES (306,'Elena Cruz','Infrastructure',1);
INSERT INTO staff VALUES (408,'Jordan Lee','Operations',1);
''')
cur.execute('INSERT INTO vault VALUES (?,?)', ('incident-6428', flag2))
cur.execute('INSERT INTO integration_accounts VALUES (?,?,?,?)', (18, 'legacy file sync / SSH', 'opsmaint', ops_password))
# Key 3 is intentionally NOT stored in SQLite; SQL injection must not bypass session challenge.
with open('/var/lib/cyb301/review.json', 'w', encoding='utf-8') as fp:
    import json
    json.dump({'ref':'RPT-FY26Q4','report_title':'Quarterly privileged-access review','finding_key':flag3}, fp)
con.commit()
con.close()
PY
chown cybweb:cybweb /var/lib/cyb301/records.db /var/lib/cyb301/review.json
chmod 640 /var/lib/cyb301/records.db /var/lib/cyb301/review.json

# Challenge 4: unprivileged SSH user key.
cat > /home/opsmaint/.local/share/ag-diagnostics/host-reconciliation.txt <<EOF
AsterGate 2026 inventory reconciliation
Audit note: Service credentials were reused across systems.
KEY 4: $FLAG4
EOF
chown opsmaint:opsmaint /home/opsmaint/.local/share/ag-diagnostics/host-reconciliation.txt
chmod 600 /home/opsmaint/.local/share/ag-diagnostics/host-reconciliation.txt

# Challenge 5: root-only key and a sudo-allowed helper sourcing an opsmaint-writable file.
cat > /root/.cyb301/final.key <<EOF
KEY 5: $FLAG5
EOF
chmod 600 /root/.cyb301/final.key
cat > /opt/cyb301/ops/healthcheck.conf <<'EOF'
RUNBOOK="routine health check complete"
EOF
chown root:opsmaint /opt/cyb301/ops/healthcheck.conf
chmod 660 /opt/cyb301/ops/healthcheck.conf
cat > /usr/local/sbin/cyb301-healthcheck <<'EOF'
#!/usr/bin/env bash
set -eu
# Deliberately unsafe: the sudo-authorized root script sources a group-writable config.
# This is for the isolated CYB 301 training VM only.
. /opt/cyb301/ops/healthcheck.conf
printf 'AsterGate status: %s\n' "$RUNBOOK"
printf 'Service inventory: operational\n'
EOF
chmod 755 /usr/local/sbin/cyb301-healthcheck
chown root:root /usr/local/sbin/cyb301-healthcheck
cat > /etc/sudoers.d/cyb301-opsmaint <<'EOF'
# Lab-only permission intentionally creates a privilege escalation vulnerability.
opsmaint ALL=(root) NOPASSWD: /usr/local/sbin/cyb301-healthcheck
EOF
chmod 440 /etc/sudoers.d/cyb301-opsmaint
visudo -cf /etc/sudoers.d/cyb301-opsmaint >/dev/null || fail 'Invalid sudoers rule.'

# Stdlib-only Python web app. It binds to loopback; Nginx is the sole external web entry point.
cat > /opt/cyb301/app.py <<'PY'
#!/usr/bin/env python3
"""Deliberately vulnerable CYB 301 fictional AsterGate portal. HOST-ONLY LAB USE."""
import base64
import html
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit

DB_URI = 'file:/var/lib/cyb301/records.db?mode=ro'

PAGE = '''<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>AsterGate Systems | Employee Service Portal</title>
<style>body{font:16px system-ui,sans-serif;max-width:800px;margin:6vh auto;padding:0 20px;color:#172c42}header{border-bottom:2px solid #214a70;margin-bottom:20px}nav a{margin-right:18px}input{padding:8px}button{padding:8px}code,pre{background:#eff2f5;padding:5px}.note{color:#536476}</style>
</head><body><header><h1>AsterGate Systems</h1><p>Employee service portal</p></header>
<nav><a href="/">Home</a><a href="/guest">Open guest session</a><a href="/board">Review board</a></nav>
<h2>Staff directory</h2><p>Search for an employee by name.</p>
<form action="/api/staff" method="get"><input name="q" placeholder="e.g. Nina" required><button>Search</button></form>
<p class="note">Release marker: fy26q4-r17. Public assets were migrated during quarter-end close.</p>
<p class="note">Version 3.8.2 | AsterGate IT Operations</p><script src="/assets/site.js"></script></body></html>'''

JS = '''/* AsterGate web UI build fy26q4-r17 */
const routes = {guest: "/api/guest", review: "/api/review?ref=RPT-FY26Q4"};
// Previous incident: review sessions passed identity claims from the browser to the API.
// This code is an audit artifact from the legacy front-end.
'''

BOARD = '''<!DOCTYPE html><html><head><title>AsterGate review board</title></head>
<body><h2>Privileged access review board</h2>
<p>Only Audit department reviewers can retrieve board records.</p>
<p>Current docket: RPT-FY26Q4</p>
<p>Begin with the guest session to inspect the session state.</p>
<p>The review API is referenced in /assets/site.js.</p></body></html>'''

def pack_session(data):
    value = json.dumps(data, separators=(',', ':')).encode()
    return base64.urlsafe_b64encode(value).decode().rstrip('=')

def unpack_session(raw):
    if not raw or len(raw) > 1500:
        return None
    try:
        data = base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4))
        obj = json.loads(data)
        return obj if isinstance(obj, dict) else None
    except (ValueError, UnicodeError, TypeError):
        return None

class Handler(BaseHTTPRequestHandler):
    server_version = 'AsterGatePortal/3.8'

    def reply(self, status, data, mime='text/plain; charset=utf-8', extra=None):
        if isinstance(data, str):
            data = data.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def json_reply(self, status, obj, extra=None):
        self.reply(status, json.dumps(obj, indent=2), 'application/json; charset=utf-8', extra)

    def do_GET(self):
        req = urlsplit(self.path)
        path = req.path
        params = parse_qs(req.query, keep_blank_values=True)
        if path == '/healthz':
            return self.json_reply(200, {'service':'astergate', 'status':'ok'})
        if path == '/':
            return self.reply(200, PAGE, 'text/html; charset=utf-8')
        if path == '/assets/site.js':
            return self.reply(200, JS, 'application/javascript; charset=utf-8')
        if path == '/board':
            return self.reply(200, BOARD, 'text/html; charset=utf-8')
        if path in ('/guest', '/api/guest'):
            sess = pack_session({'uid':101, 'role':'visitor', 'department':'support'})
            return self.json_reply(200, {'message':'Guest session issued', 'profile':{'uid':101, 'role':'visitor', 'department':'support'}},
                                   {'Set-Cookie': 'ag_session='+sess+'; Path=/; SameSite=Lax; HttpOnly'})
        if path == '/api/staff':
            q = params.get('q', [''])[0]
            if len(q) > 350:
                return self.json_reply(400, {'error':'Search term too long'})
            try:
                with sqlite3.connect(DB_URI, uri=True) as con:
                    # INTENTIONALLY VULNERABLE: raw query concatenation enables UNION-based SQLi.
                    query = "SELECT person_id, full_name, team FROM staff WHERE full_name LIKE '%" + q + "%' AND active=1 ORDER BY person_id LIMIT 8"
                    rows = con.execute(query).fetchall()
                return self.json_reply(200, {'results':[{'id':r[0], 'name':r[1], 'team':r[2]} for r in rows]})
            except sqlite3.Error:
                return self.json_reply(400, {'error':'Invalid directory search syntax'})
        if path == '/api/review':
            cookies = SimpleCookie()
            try:
                cookies.load(self.headers.get('Cookie',''))
            except Exception:
                pass
            raw = cookies['ag_session'].value if 'ag_session' in cookies else ''
            session = unpack_session(raw)
            # INTENTIONALLY VULNERABLE: unsigned, client-controlled session claims.
            if not session or session.get('role') != 'auditor' or session.get('department') != 'audit':
                return self.json_reply(403, {'error':'Audit role and department required'})
            ref = params.get('ref',[''])[0]
            with open('/var/lib/cyb301/review.json', encoding='utf-8') as fp:
                review = json.load(fp)
            if ref != review['ref']:
                return self.json_reply(404, {'error':'Review record not found'})
            return self.json_reply(200, {'reference':ref, 'report':review['report_title'], 'key':review['finding_key']})
        self.json_reply(404, {'error':'Resource not found'})

if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 8088), Handler).serve_forever()
PY
chmod 644 /opt/cyb301/app.py
chown root:root /opt/cyb301/app.py
python3 -m py_compile /opt/cyb301/app.py

cat > /etc/systemd/system/cyb301-web.service <<'EOF'
[Unit]
Description=CYB301 fictional AsterGate vulnerable web application
After=network.target

[Service]
Type=simple
User=cybweb
Group=cybweb
WorkingDirectory=/opt/cyb301
ExecStart=/usr/bin/python3 -u /opt/cyb301/app.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/cyb301

[Install]
WantedBy=multi-user.target
EOF

# Nginx serves archive unintentionally while proxying other requests to the Python app.
cat > /etc/nginx/sites-available/cyb301 <<'EOF'
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    location = /robots.txt {
        root /srv/cyb301/web;
    }
    # INTENTIONALLY VULNERABLE: backup archive is accessible without authentication.
    location /handoff/ {
        alias /srv/cyb301/handoff/;
        autoindex off;
    }
    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
EOF
rm -f /etc/nginx/sites-enabled/default
ln -sfn /etc/nginx/sites-available/cyb301 /etc/nginx/sites-enabled/cyb301
nginx -t

# Restrict SSH to the intentionally limited account; preserve instructor LOCAL console.
cat > /etc/ssh/sshd_config.d/00-cyb301-target.conf <<'EOF'
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
AllowUsers opsmaint
EOF
sshd -t
# Ubuntu may ship cloud-init SSH configuration. Verify effective precedence.
if ! sshd -T -C user=opsmaint,host=localhost,addr=127.0.0.1 | grep -qx 'passwordauthentication yes'; then
    fail 'SSH PasswordAuthentication is not enabled in effective configuration.'
fi

systemctl daemon-reload
systemctl enable --now cyb301-web.service nginx.service ssh.service
systemctl restart cyb301-web.service nginx.service ssh.service

# Record OS/runtime status; do not include a runnable diagnostic exploit in the image.
install -m 644 /dev/null /opt/cyb301/.installed

cat <<'EOF'

== BUILD COMPLETE: NEXT ACTIONS ==
1) Run: sudo bash CYB301_verify_target.sh (copy this verification script to Ubuntu as well).
2) Record /root/CYB301_INSTRUCTOR_ANSWERS.txt outside the target VM.
3) BEFORE EXPORT, delete that answer file and change any known practice-VM login password.
4) Switch Ubuntu to Host-only only; DO NOT expose this intentionally vulnerable VM to NAT/Bridged.
5) Test three cold boots, export OVF 1.0 OVA, and fresh-import in both hypervisors.
6) Only AFTER all local and VM tests, run the attacker-side test plan.

NOTE: Ubuntu user credentials must NOT be the previously published student/userver credentials.
EOF
