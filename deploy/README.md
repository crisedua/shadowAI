# Hosted portal on a VPS

Each client signs in with a private account, uploads logs over HTTPS, the server analyses them, and the report stays visible
only to that client and to the admin account. Raw logs are deleted as soon as the analysis ends; reports after 30 days.

You need: a Linux VPS (Ubuntu 22.04 or newer, 2 GB RAM, enough disk for the largest upload), and a domain or subdomain
(for example `audit.yourdomain.com`) whose DNS A record points to the server's IP address.

## 1. Install (once, as root on the server)

```bash
apt update && apt install -y python3 git caddy
```

```bash
git clone https://github.com/crisedua/shadowAI /opt/shadowai
```

```bash
useradd --system --home /var/lib/shadowai --create-home --shell /usr/sbin/nologin shadowai && chmod 700 /var/lib/shadowai
```

## 2. HTTPS

Edit `deploy/Caddyfile`, replace `audit.example.com` with your domain, then:

```bash
cp /opt/shadowai/deploy/Caddyfile /etc/caddy/Caddyfile && systemctl reload caddy
```

## 3. Start the portal

```bash
cp /opt/shadowai/deploy/shadowai-portal.service /etc/systemd/system/ && systemctl daemon-reload && systemctl enable --now shadowai-portal
```

Allow only SSH and web traffic through the firewall:

```bash
ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable
```

## 4. Accounts

Your own account (sees every client, can upload on a client's behalf):

```bash
cd /opt/shadowai && sudo -u shadowai python3 -m shadowai account add "Your name" --admin --data /var/lib/shadowai
```

One account per client:

```bash
cd /opt/shadowai && sudo -u shadowai python3 -m shadowai account add "Client S.A." --lang es --data /var/lib/shadowai
```

The command prints the user name and a generated password once. Send the password through a different channel than the
portal address (for example the address by email and the password by phone). Other actions: `account list`,
`account reset USER`, `account remove USER --purge`.

## How a client uses it: the local agent (recommended)

After signing in, the client downloads `shadowai-agent.pyz` from the portal and runs it where the log files are
(needs Python 3.10 or newer, nothing to install):

```bash
python3 shadowai-agent.pyz https://audit.yourdomain.com /path/to/logs --user client-user --lang es --tz America/Santiago
```

1. The agent reads the logs on the client's computer and replaces every user, IP address and device with a token.
2. It shows what it will send and asks before sending. `--dry-run` writes the file for inspection and sends nothing.
3. The portal analyses the tokens and shows the report on screen, marked "tokens only".
4. The agent downloads the result and rebuilds the report with real names in a local folder.

What reaches the server: time, token, bytes, allowed/blocked for every record; site, path (without query string) and
client software only for AI services. Other sites are sent as `other.invalid`. The token table (`identity_key.csv`)
and the secret that makes the tokens (`~/.shadowai/agent.key`) never leave the client's computer.

With `--assets directory.csv`, only departments are sent, so the portal report can still group by department.

The portal also accepts the original log files through the browser. Those reach the server with names and addresses.

## What protects the data

- HTTPS only. The portal refuses to listen on a network interface without TLS.
- Passwords are stored as scrypt hashes. Five failed sign-ins lock the user and the address for 15 minutes.
- A client can reach only its own folder; every report request is checked against the signed-in account.
- Raw logs are deleted when the analysis ends, also when it fails. Reports are deleted after `--retention-days` (default 30).
- Sign-ins, uploads, report views and deletions are written to `/var/lib/shadowai/audit.log`.

## What it does not do

- Reports are not encrypted on disk. Use a VPS with disk encryption, or tick "pseudonymise" so reports carry no names.
- No two-factor sign-in and no self-service password change; reset a password with `account reset`.
- One analysis runs at a time; others wait in a queue.
- Upload limit is 10 GB per audit (`--max-upload-gb`). Ask clients to send compressed files (.gz or .zip).

To update: `cd /opt/shadowai && git pull && systemctl restart shadowai-portal`.
