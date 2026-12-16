# deploy

Python: 3.12 or newer, because the sendermap dependency requires it. The droplet runs 3.12.3 for both the system Python and `~/.venv` (checked 2026-10-22), and the Sendermap service on the same droplet (`sendermap.service`, its own `~/sendermap-venv`) runs on it too. After an OS upgrade, check `~/.venv/bin/python --version` before `pip install -r requirements.txt`.

- `dns-auditor.service`: template of the systemd unit. The live copy is `/etc/systemd/system/dns-auditor.service` on the droplet.
- `nginx.conf`: copy of the droplet's nginx site config, with the user replaced by DEPLOY_USER. The live file is `/etc/nginx/sites-enabled/dns-audit`; change it there, run `sudo nginx -t`, reload nginx, then update this copy.

  The asset version check (`$asset_v`, 2026-12-16) was made in this copy first. It gives the year long immutable cache only to the `?v=` named by the file in `deploy/asset-version/`, and since nginx reads that file from the checkout, every later deploy moves it with no reload. Install it once, after the change has deployed, as the account that owns the checkout and from inside the checkout. First look at the difference, which should be only the asset version lines:

  ```bash
  sed "s|DEPLOY_USER|$USER|g" deploy/nginx.conf | diff /etc/nginx/sites-enabled/dns-audit -
  ```

  Then install it, keeping a backup and putting it back if `nginx -t` fails:

  ```bash
  sudo cp /etc/nginx/sites-enabled/dns-audit ~/dns-audit.nginx.bak && sed "s|DEPLOY_USER|$USER|g" deploy/nginx.conf | sudo tee /etc/nginx/sites-enabled/dns-audit >/dev/null && sudo nginx -t && sudo systemctl reload nginx || { sudo cp ~/dns-audit.nginx.bak /etc/nginx/sites-enabled/dns-audit; echo restored; }
  ```

  Check from outside: `curl -sI "https://dns-audit.com/static/theme.js?v=0000000000" | grep -i cache-control` shows `max-age=3600, must-revalidate`, and the same request with the `?v=` from the live home page shows `immutable`.
- `no-dns-default-route.conf`: systemd-networkd drop-in that keeps the private interface out of DNS routing. On a droplet with a private network interface, install it and reload:

  ```bash
  sudo mkdir -p /etc/systemd/network/10-netplan-eth1.network.d
  sudo cp deploy/no-dns-default-route.conf /etc/systemd/network/10-netplan-eth1.network.d/
  sudo networkctl reload
  ```

  Then confirm NXDOMAIN comes back through the stub in milliseconds, not after a timeout: `dig +time=5 +tries=1 zz-probe.mozilla.org TXT` shows `status: NXDOMAIN`, `SERVER: 127.0.0.53` and a query time of a few ms. Without it, every NXDOMAIN through 127.0.0.53 timed out on 2026-10-12 while positive answers kept working (Doc 100).
