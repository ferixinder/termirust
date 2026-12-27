# Run your own sync server

[Türkçe](SELF-HOSTING.tr.md)

`termirust-sync` keeps the vaults of your computers the same. It is one small program with
one data directory. It runs on a VPS, a computer at home or a NAS, with or without a domain.

Everything is encrypted on your computers before it is sent. The server cannot read host
names, passwords or keys. It does see how many devices you have, their IP addresses, and when
and how much they sync. The details are in [SYNC.md](SYNC.md).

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
echo "DOMAIN=sync.example.org" > .env
docker compose -f compose.domain.yaml up -d
docker compose -f compose.domain.yaml exec sync /termirust-sync enroll
```

## Without Docker

Build the program with `cargo build --release --package termirust-sync-server`. It is then at
`target/release/termirust-sync`. On Linux with systemd:

```sh
sudo install target/release/termirust-sync /usr/local/bin/
sudo install -m 644 deploy/termirust-sync.toml /etc/
sudo install -m 644 deploy/termirust-sync.service /etc/systemd/system/
sudo useradd --system --shell /usr/sbin/nologin termirust-sync
sudoedit /etc/termirust-sync.toml   # at least the origin
sudo systemctl enable --now termirust-sync
sudo -u termirust-sync termirust-sync --config /etc/termirust-sync.toml enroll
```

Always run the commands as the user of the service, otherwise it cannot open its own files.

On Windows and macOS, start `termirust-sync --config termirust-sync.toml serve`. The settings
are explained in [`deploy/termirust-sync.toml`](../deploy/termirust-sync.toml). Every one can
also come from the environment, such as `TERMIRUST_SYNC_ORIGIN`.

## Connect your computers

1. Run `enroll` for each person. The code works once and for 15 minutes. Whoever has it can use
   an account on your server, so send it privately.
2. In termirust, open the settings and choose **Set up syncing**. Enter the code.
3. Keep the recovery code. It is the only way back when all your computers are lost.
4. On the other computers, choose **Join another computer**. The code for it comes from
   **Add a computer** on the first one. Compare the short code on both screens.

## Look after it

| Command | What it does |
| --- | --- |
| `accounts` | Lists the accounts and how much space they take |
| `disable ACCOUNT` | Locks an account out and keeps its data; `enable` lets it in again |
| `delete ACCOUNT --yes` | Deletes an account and its data for good |
| `backup DIRECTORY` | Writes a copy into a new directory while the server runs |
| `health` | Succeeds if the server accepts connections |

**Backups.** The copy holds the database and the TLS key. The records in it are encrypted, but
whoever has the key can pretend to be your server, so keep it private. With Docker:

```sh
docker compose exec sync /termirust-sync backup /data/backup
docker compose cp sync:/data/backup ./backup
```

To restore, stop the server and use the copy as its data directory. Do this only with a current
copy: computers that have already seen something newer refuse an older state, because it could
be an attack. They keep all their records. Then turn syncing off there and set up a new account.

**A new address or key.** Change `origin` or `tls`, then run `endpoint --apply` and restart the
server. Enter the code it prints on every computer under **Change server address**.

**Updates.** Make a backup, replace the program or run `docker compose up -d --build`, and
restart. Data from older versions is taken over.

## If it does not connect

- The origin must be exactly the address your computers use, with the port unless it is 443.
- The server listens only on its own machine unless `listen` says otherwise. The Docker image
  already listens on all addresses.
- Open the port in the firewall, and forward it in your router if you want to sync from outside.
  A VPN is safer than an open port.
- Another proxy than Caddy must allow TLS 1.3 only, turn early data off, overwrite the header
  with the client's address and allow bodies of 24 MiB.
