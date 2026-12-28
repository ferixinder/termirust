# Run your own sync server

[Türkçe](SELF-HOSTING.tr.md)

`termirust-sync` keeps the vaults of your computers the same. It is one small program with
one data directory. It runs on a VPS, a computer at home or a NAS, with or without a domain.

Everything is encrypted on your computers before it is sent. The server cannot read host
names, passwords or keys. It does see how many computers you have, what they are called, their IP
addresses, and when and how much they sync. The details are in [SYNC.md](SYNC.md).

One person needs one account, however many computers there are. In a team, everybody gets an
account of their own.

## With Docker

You need Docker with the compose plugin and a copy of this repository.

**Without a domain**, for example at home, on a NAS or in a VPN such as WireGuard or Tailscale.
Use the address under which your computers reach the machine:

```sh
cd deploy
echo "ORIGIN=https://192.168.1.10:8443" > .env
docker compose up -d
docker compose exec sync /termirust-sync enroll
```

No certificate is needed: the setup code tells your computers which key the server has, and
they accept no other one.

**With a domain** that points to the machine. The ports 80 and 443 must be free and reachable,
so that Caddy can get a certificate:

```sh
cd deploy
printf 'COMPOSE_FILE=compose.domain.yaml\nDOMAIN=sync.example.org\n' > .env
docker compose up -d
docker compose exec sync /termirust-sync enroll
```

Releases after 0.1.0 also have a finished image, `ghcr.io/ferixinder/termirust-sync`. To use it
instead of building one, run
`docker pull ghcr.io/ferixinder/termirust-sync && docker tag ghcr.io/ferixinder/termirust-sync termirust-sync`
and start with `docker compose up -d --no-build`.

Docker Desktop on Windows and macOS, rootless Docker and IPv6 often hide the addresses of the
clients. They then share one set of limits, and a stranger can use it up. On such a machine,
stay inside a VPN or run the program without Docker.

## With Coolify

Coolify already has a proxy that gets certificates, so the server goes behind it. Point the domain
to the machine, create a resource of the type **Docker Compose Empty** and paste this, with your
own domain in both places:

```yaml
services:
  web:
    image: caddy:2
    restart: unless-stopped
    command: caddy reverse-proxy --from http://:80 --to 127.0.0.1:8443
    labels:
      - traefik.enable=true
      - traefik.http.routers.termirust.rule=Host(`sync.example.org`)
      - traefik.http.routers.termirust.entryPoints=https
      - traefik.http.routers.termirust.tls=true
      - traefik.http.routers.termirust.tls.certresolver=letsencrypt
      - traefik.http.routers.termirust.service=termirust
      - traefik.http.services.termirust.loadbalancer.server.port=80
  sync:
    image: ghcr.io/ferixinder/termirust-sync:latest
    restart: unless-stopped
    network_mode: "service:web"
    depends_on: [web]
    environment:
      TERMIRUST_SYNC_ORIGIN: https://sync.example.org
      TERMIRUST_SYNC_TLS: proxy
      TERMIRUST_SYNC_TRUSTED_PROXIES: 127.0.0.1
      TERMIRUST_SYNC_CLIENT_IP_HEADER: x-real-ip
    volumes:
      - data:/data
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]

volumes:
  data:
```

- Leave **Domains** empty for both services. The labels tell Coolify's proxy where to send the
  domain. They are for Traefik, which Coolify uses unless you have chosen another proxy.
- `web` is there because the server only accepts one known proxy. The two containers share one
  network, and nothing else reaches the server directly.
- Other containers in the Docker network of this resource can reach `web` and claim any client
  address. That gets them around the limits per address, not into the data. So do not
  connect the resource to Coolify's **Predefined network**, and do not let Traefik trust forwarded
  headers from everybody (`forwardedHeaders.insecure`). Neither is on by default.
- No port has to be opened besides 80 and 443, which Coolify uses anyway.
- The container has no shell. For a setup code open the terminal of the server, not of the
  container, and run
  `docker exec $(docker ps -qf ancestor=ghcr.io/ferixinder/termirust-sync:latest) /termirust-sync enroll`.
- To update, press **Redeploy** with **Pull latest images**. The data stays in the volume.
- The proxy of Cloudflare can be in front of it. Set **SSL/TLS** to **Full (strict)** there once
  Coolify has its certificate; “Flexible” ends in endless redirects. All clients then
  share the limits of a few Cloudflare addresses.
- Coolify's proxy also offers TLS 1.2 to browsers. termirust itself only uses TLS 1.3.

**From a port to a domain.** Up to version 0.3.0 this guide opened a port such as 8443 instead. That
still works for termirust, but browsers warn on the page of the server, and for some domains, such
as all that end in `.dev`, they refuse to open it. To change over, paste the text above, keep the
name of your volume and deploy. The server then stops with “the devices know another address or key”.
In the terminal of the server, tell it the new address:

```sh
docker volume ls -q | grep _data   # find the volume of this resource
docker run --rm -v VOLUME:/data \
  -e TERMIRUST_SYNC_ORIGIN=https://sync.example.org \
  -e TERMIRUST_SYNC_TLS=proxy \
  -e TERMIRUST_SYNC_TRUSTED_PROXIES=127.0.0.1 \
  -e TERMIRUST_SYNC_CLIENT_IP_HEADER=x-real-ip \
  ghcr.io/ferixinder/termirust-sync:latest endpoint --apply
```

It starts by itself within a minute. Enter the printed code on every computer under **Change server
address**, and keep it with the recovery code.

## Without Docker

Releases after 0.1.0 have a `termirust-sync` package for Windows, macOS and Linux, with a
settings file in it. To build the program yourself, run
`cargo build --release --package termirust-sync-server`. It is then in `target/release`, and the
other files are in `deploy`.

On Linux with systemd, one command installs the newest version, starts it and prints a setup
code. It takes the address of the machine. Run it again to update; settings and data stay, and a
copy of the data is made first:

```sh
curl -fsSL https://raw.githubusercontent.com/ferixinder/termirust/main/deploy/install.sh | sudo sh
```

For another address, such as a name or the one in a VPN, put it at the end:
`... | sudo sh -s -- https://sync.example.org:8443`.

The same by hand, in the folder of the unpacked package:

```sh
sudo install termirust-sync /usr/local/bin/
sudo install -m 644 termirust-sync.toml /etc/
sudo install -m 644 termirust-sync.service /etc/systemd/system/
sudo useradd --system --shell /usr/sbin/nologin termirust-sync
sudoedit /etc/termirust-sync.toml   # at least the origin
sudo systemctl enable --now termirust-sync
sudo -u termirust-sync termirust-sync --config /etc/termirust-sync.toml enroll
```

Always run the commands as the user of the service, otherwise it cannot open its own files.

With a certificate from certbot, choose `tls = "files"`. Certbot keeps its files for root, so
let it copy them for the service after each renewal. Save this as
`/etc/letsencrypt/renewal-hooks/deploy/termirust-sync`, make it executable and run it once with
`RENEWED_LINEAGE=/etc/letsencrypt/live/sync.example.org`:

```sh
#!/bin/sh
# Certbot calls this for every certificate, also those of other programs.
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/sync.example.org ] || exit 0
install -d -o termirust-sync -m 700 /etc/termirust-sync
install -o termirust-sync -m 600 "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" \
  /etc/termirust-sync/
```

On Windows and macOS, start `termirust-sync --config termirust-sync.toml serve`. The settings
are explained in [`deploy/termirust-sync.toml`](../deploy/termirust-sync.toml). Every one can
also come from the environment, such as `TERMIRUST_SYNC_ORIGIN`. Put the data into a directory
that only your user can open.

## Connect your computers

1. Run `enroll` for each person. The code works once and for 15 minutes. Whoever has it can use
   an account on your server, so send it privately.
2. In termirust, open the settings and choose **Set up a new server**. Enter the code.
3. Keep the recovery code. It is the only way back when all your computers are lost and nobody
   knows the password.
4. Choose a user name and a password. Every computer that syncs can change them later.
5. On the other computers, choose **Sign in**, at the first start or in the settings. Enter the
   address of the server, such as `sync.example.org:8443`, the user name and the password.
   Everything arrives at once.

When a computer already has hosts, choose what happens with them: **Sync all**, or **Let me
choose**. If you choose, a right click on a host or group in the side panel and **Sync** sends it.
**Only on this computer** in the same menu takes it back from the others.

The password opens everything, and whoever has the data of the server can try to guess it. So
let termirust suggest one, and keep it in a password manager.

Without a password, a computer can also be added with **Connect with a code**. The code comes
from **Add a computer** on a connected one. Compare the short code on both screens.

## The page of the server

Open the address of the server in a browser, such as `https://sync.example.org:8443`, and sign in
with the same user name and password as in termirust. There you see your computers, when they last
connected and how much space you use, and you can lock a computer. It then can no longer sync, but
keeps what it has. To delete your hosts there too, remove it in the sync settings of termirust.

The first account of the server is its admin. It also sees the other accounts, locks them and
creates setup codes. `termirust-sync admin ACCOUNT` makes another account an admin, and `--off`
takes that back. A server that already had accounts before this version has no admin until you run
it; `termirust-sync accounts` shows the ID. Nobody can see hosts or passwords there.

The password stays in the browser. But the page itself comes from the server: if somebody else
controls it, do not enter your password there. An account without a password cannot use the page.

Without a public certificate (`tls = "self-signed"`) the browser warns, because it does not know the
key of your server. For domains with HSTS, among them all that end in `.dev` or `.app`, it does not
open the page at all. termirust itself is not affected.

![The page of the server with two computers and one account](images/panel.png)

## Look after it

| Command | What it does |
| --- | --- |
| `accounts` | Lists the accounts, their user names and how much space they take |
| `disable ACCOUNT` | Locks an account out and keeps its data; `enable` lets it in again |
| `admin ACCOUNT` | Lets an account manage the others on the page; `--off` takes that back |
| `delete ACCOUNT --yes` | Deletes an account and its data for good |
| `backup DIRECTORY` | Writes a copy into a new directory while the server runs. `--replace` replaces an older one |
| `health` | Succeeds if the server accepts connections |

**Backups.** The copy holds the database and the TLS key. The records in it are encrypted, but
whoever has the key can pretend to be your server, so keep it private. With Docker, in the
directory `deploy`:

```sh
docker compose exec sync /termirust-sync backup /data/backup --replace
docker compose cp sync:/data/backup "$HOME/termirust-backup-$(date +%F-%H%M)"
```

To restore without Docker, stop the server, empty its data directory, put the files of the copy
there and give them to the user of the service. With Docker:

```sh
docker compose down
docker run --rm -v deploy_data:/data -v "$HOME/termirust-backup-2026-12-27-1830:/backup:ro" busybox \
  sh -c 'test -f /backup/relay.db && rm -rf /data/* && cp /backup/* /data/ && chown -R 65532:65532 /data'
docker compose up -d
```

Do this only with a current copy: computers that have already seen something newer refuse an
older state, because it could be an attack. They keep all their records. Then turn syncing off
there and set up a new account.

**A new address.** Change `origin` or `tls`, run `endpoint --apply` and restart the server. Enter
the code it prints on every computer under **Change server address**. With Docker, change `.env`
and then:

```sh
docker compose down
docker compose run --rm sync endpoint --apply
docker compose up -d
```

Keep that code with the recovery code. The recovery code still names the old address, so both are
needed when all computers are lost. `endpoint` prints it again at any time.

**The sign-in key.** `sign-in.key` belongs to the user names and passwords of the people who
sign in with one. Whoever has it together with `relay.db` can try passwords as fast as their
computers allow. So take it out of the copy and keep it elsewhere, for example in a password
manager. If it is lost, the devices keep syncing, but every password has to be set again on a
connected computer.

**A stolen key.** If somebody else may have the key of the server or an old backup, run
`endpoint --new-key` in the same way.

**Updates.** Make a backup, replace the program or run `docker compose up -d --build`, and
restart. Data from older versions is taken over.

## If it does not connect

- The origin must be exactly the address your computers use, with the port unless it is 443.
- The server listens only on its own machine unless `listen` says otherwise. The Docker image
  already listens on all addresses.
- Open the port in the firewall, and forward it in your router if you want to sync from outside.
  A VPN is safer than an open port.
- Another proxy than Caddy should allow TLS 1.3 only (Coolify's also offers 1.2 to browsers). It
  must turn early data off, overwrite the header with the client's address and allow bodies of
  24 MiB. The way from the proxy to the server is not encrypted, so keep both on one machine or in a network that is only theirs.
