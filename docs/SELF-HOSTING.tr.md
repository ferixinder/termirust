# Kendi eşitleme sunucunu çalıştır

[English](SELF-HOSTING.md)

`termirust-sync`, bilgisayarlarındaki kasaları aynı tutar. Tek bir veri klasörü olan küçük bir
programdır. VPS'te, evdeki bir bilgisayarda veya NAS'ta, alan adıyla ya da alan adı olmadan
çalışır.

Her şey gönderilmeden önce kendi bilgisayarında şifrelenir. Sunucu; sunucu adlarını, parolaları
ve anahtarları okuyamaz. Kaç bilgisayarın olduğunu, bunların adlarını ve IP adreslerini, ne zaman
ve ne kadar veri eşitlendiğini ise görür. Ayrıntılar [SYNC.md](SYNC.md) dosyasında (İngilizce).

Kaç bilgisayarı olursa olsun bir kişiye bir hesap yeter. Ekiplerde herkesin kendi hesabı olur.

## Docker ile

Compose eklentisiyle birlikte Docker ve bu deponun bir kopyası gerekir.

**Alan adı olmadan**, örneğin evde, NAS'ta veya WireGuard ya da Tailscale gibi bir VPN içinde.
Bilgisayarlarının makineye ulaştığı adresi yaz:

```sh
cd deploy
echo "ORIGIN=https://192.168.1.10:8443" > .env
docker compose up -d
docker compose exec sync /termirust-sync enroll
```

Sertifika gerekmez: Kurulum kodu, sunucunun anahtarını bilgisayarlarına bildirir. Onlar da
başka bir anahtarı kabul etmez.

**Makineyi gösteren bir alan adıyla.** Caddy'nin sertifika alabilmesi için 80 ve 443 portları
boş ve dışarıdan erişilebilir olmalı:

```sh
cd deploy
printf 'COMPOSE_FILE=compose.domain.yaml\nDOMAIN=sync.example.org\n' > .env
docker compose up -d
docker compose exec sync /termirust-sync enroll
```

0.1.0'dan sonraki sürümlerde hazır bir imaj da var: `ghcr.io/ferixinder/termirust-sync`. Kendin
derlemek yerine bunu kullanmak için
`docker pull ghcr.io/ferixinder/termirust-sync && docker tag ghcr.io/ferixinder/termirust-sync termirust-sync`
çalıştır ve `docker compose up -d --no-build` ile başlat.

Windows ve macOS'taki Docker Desktop, rootless Docker ve IPv6 çoğu zaman istemci adreslerini
gizler. Bu durumda tüm istemciler aynı sınırları paylaşır ve bir yabancı bu sınırları
doldurabilir. Böyle bir makinede VPN içinde kal veya programı Docker olmadan çalıştır.

## Coolify ile

Coolify'da sertifika alan bir vekil sunucu zaten var, bu yüzden sunucu onun arkasında çalışır. Alan
adını makineye yönlendir, **Docker Compose Empty** türünde bir kaynak oluştur ve bunu iki yerde de
kendi alan adınla yapıştır:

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

- İki servisin de **Domains** alanını boş bırak. Alan adının nereye gideceğini Coolify'ın vekiline
  etiketler söyler. Etiketler Traefik içindir; başka bir vekil seçmediysen Coolify onu kullanır.
- `web` servisi gerekli, çünkü sunucu yalnızca tanıdığı tek bir vekilden bağlantı kabul eder. İki
  kapsayıcı aynı ağı paylaşır, sunucuya başka hiçbir şey doğrudan ulaşamaz.
- Bu kaynağın Docker ağındaki başka kapsayıcılar `web` servisine ulaşıp istedikleri istemci adresini
  bildirebilir. Böylece adres başına sınırları aşarlar, ama verilere ulaşamazlar. Bu yüzden kaynağı
  Coolify'ın **Predefined network** ağına bağlama ve Traefik'in yönlendirme başlıklarında herkese
  güvenmesine izin verme (`forwardedHeaders.insecure`). İkisi de başlangıçta kapalıdır.
- Coolify'ın zaten kullandığı 80 ve 443 dışında port açman gerekmez.
- Kapsayıcıda kabuk yok. Kurulum kodu için kapsayıcının değil sunucunun terminalini aç ve şunu
  çalıştır:
  `docker exec $(docker ps -qf ancestor=ghcr.io/ferixinder/termirust-sync:latest) /termirust-sync enroll`.
- Güncellemek için **Pull latest images** ile **Redeploy** yap. Veriler birimde kalır.
- Önünde Cloudflare'in vekili de olabilir. Coolify sertifikayı alınca orada **SSL/TLS** ayarını **Full
  (strict)** yap; "Flexible" sonsuz yönlendirmeye yol açar. Bu durumda tüm istemciler birkaç
  Cloudflare adresinin sınırlarını paylaşır.
- Coolify'ın vekili tarayıcılara TLS 1.2 de sunar. termirust yalnızca TLS 1.3 kullanır.

**Porttan alan adına geçiş.** Bu rehber 0.3.0 dahil önceki sürümlerde bunun yerine 8443 gibi bir
port açıyordu. termirust için bu hâlâ çalışır, ama tarayıcılar sunucunun sayfasında uyarı verir.
`.dev` ile bitenler gibi bazı alan adlarında ise sayfayı hiç açmaz. Geçmek için yukarıdaki metni
yapıştır, biriminin adını koru ve deploy et. Sunucu "the devices know another address or key"
hatasıyla durur. Sunucunun terminalinde ona yeni adresi bildir:

```sh
docker volume ls -q | grep _data   # bu kaynağın birimini bul
docker run --rm -v BİRİM:/data \
  -e TERMIRUST_SYNC_ORIGIN=https://sync.example.org \
  -e TERMIRUST_SYNC_TLS=proxy \
  -e TERMIRUST_SYNC_TRUSTED_PROXIES=127.0.0.1 \
  -e TERMIRUST_SYNC_CLIENT_IP_HEADER=x-real-ip \
  ghcr.io/ferixinder/termirust-sync:latest endpoint --apply
```

Bir dakika içinde kendiliğinden açılır. Verdiği kodu her bilgisayarda **Sunucu adresini değiştir**
bölümüne gir ve kurtarma koduyla birlikte sakla.

## Docker olmadan

0.1.0'dan sonraki sürümlerde Windows, macOS ve Linux için, ayar dosyasını da içeren bir
`termirust-sync` paketi bulunur. Programı kendin derlemek için
`cargo build --release --package termirust-sync-server` çalıştır. Program `target/release`
klasöründe, diğer dosyalar `deploy` klasöründedir.

systemd kullanan bir Linux'ta tek komut en yeni sürümü kurar, başlatır ve bir kurulum kodu
verir. Makinenin kendi adresini kullanır. Güncellemek için yeniden çalıştır; ayarlar ve veriler
kalır, önce verinin bir kopyası alınır:

```sh
curl -fsSL https://raw.githubusercontent.com/ferixinder/termirust/main/deploy/install.sh | sudo sh
```

Alan adı veya VPN adresi gibi başka bir adres için onu sona ekle:
`... | sudo sh -s -- https://sync.example.org:8443`.

Aynısını elle yapmak için, açılmış paketin klasöründe:

```sh
sudo install termirust-sync /usr/local/bin/
sudo install -m 644 termirust-sync.toml /etc/
sudo install -m 644 termirust-sync.service /etc/systemd/system/
sudo useradd --system --shell /usr/sbin/nologin termirust-sync
sudoedit /etc/termirust-sync.toml   # en azından origin
sudo systemctl enable --now termirust-sync
sudo -u termirust-sync termirust-sync --config /etc/termirust-sync.toml enroll
```

Komutları her zaman servisin kullanıcısıyla çalıştır. Aksi halde servis kendi dosyalarını
açamaz.

Sertifikan certbot'tan geliyorsa `tls = "files"` seç. Certbot dosyalarını yalnızca root okuyabilir.
Bu yüzden her yenilemeden sonra servise kopyalatman gerekir. Aşağıdakini
`/etc/letsencrypt/renewal-hooks/deploy/termirust-sync` olarak kaydet, çalıştırılabilir yap ve bir
kez `RENEWED_LINEAGE=/etc/letsencrypt/live/sync.example.org` ile çalıştır:

```sh
#!/bin/sh
# Certbot bunu her sertifika için çağırır, başka programlarınkiler için de.
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/sync.example.org ] || exit 0
install -d -o termirust-sync -m 700 /etc/termirust-sync
install -o termirust-sync -m 600 "$RENEWED_LINEAGE/fullchain.pem" "$RENEWED_LINEAGE/privkey.pem" \
  /etc/termirust-sync/
```

Windows ve macOS'ta `termirust-sync --config termirust-sync.toml serve` ile başlat. Ayarların
açıklaması [`deploy/termirust-sync.toml`](../deploy/termirust-sync.toml) dosyasında. Her ayar
`TERMIRUST_SYNC_ORIGIN` gibi bir ortam değişkeniyle de verilebilir. Veri klasörünü yalnızca kendi
kullanıcının açabildiği bir yere koy.

## Bilgisayarlarını bağla

1. Her kişi için `enroll` çalıştır. Kod bir kez ve 15 dakika geçerlidir. Kodu alan kişi
   sunucunda hesap açabilir, bu yüzden kodu gizli bir yoldan ilet.
2. termirust'ta ayarları aç, **Yeni sunucu kur**'u seç ve kodu gir.
3. Kurtarma kodunu sakla. Tüm bilgisayarlarını kaybeder ve parolayı da bilmezsen verilerine
   yalnızca onunla ulaşabilirsin.
4. Bir kullanıcı adı ve parola belirle. Bunları sonra eşitlenen her bilgisayardan
   değiştirebilirsin.
5. Diğer bilgisayarlarda, ilk açılışta veya ayarlarda **Giriş yap**'ı seç. Sunucunun adresini
   (örneğin `sync.example.org:8443`), kullanıcı adını ve parolayı gir. Her şey hemen gelir.

Bilgisayarda zaten hostlar varsa onlara ne olacağını seç: **Hepsini eşitle** veya **Ben
seçeceğim**. Kendin seçersen yan panelde bir hosta veya gruba sağ tıklayıp **Eşitle** dediğinde
gönderilir. Aynı menüdeki **Yalnızca bu bilgisayarda** onu diğer bilgisayarlardan geri alır.

Parola her şeyi açar ve sunucudaki verileri ele geçiren biri onu tahmin etmeyi deneyebilir. Bu
yüzden parolayı termirust'a önerttir ve bir parola yöneticisinde sakla.

Parola olmadan da **Kodla bağlan** ile bilgisayar ekleyebilirsin. Kodu bağlı bir bilgisayardaki
**Bilgisayar ekle** verir. İki ekrandaki kısa kodu karşılaştır.

## Sunucunun sayfası

Sunucunun adresini (örneğin `https://sync.example.org:8443`) tarayıcıda aç ve termirust'takiyle aynı
kullanıcı adı ve parolayla giriş yap. Orada bilgisayarlarını, en son ne zaman bağlandıklarını ve ne
kadar yer kullandığını görürsün, bir bilgisayarı da kilitleyebilirsin. Kilitlenen bilgisayar artık
eşitlenemez, ama daha önce aldıkları onda kalır. Hostların oradan da silinsin istersen onu
termirust'ın eşitleme ayarlarından çıkar.

Sunucudaki ilk hesap yöneticidir. Diğer hesapları da görür, kilitler ve kurulum kodu oluşturur.
`termirust-sync admin HESAP` başka bir hesabı da yönetici yapar, `--off` bunu geri alır. Bu sürümden önce
hesabı olan bir sunucuda, sen bu komutu çalıştırana kadar yönetici yoktur; hesabın kimliğini
`termirust-sync accounts` gösterir. Orada kimse hostları veya parolaları göremez.

Parolan tarayıcıdan çıkmaz. Ama sayfanın kendisi sunucudan gelir: sunucu başkasının elindeyse
parolanı orada girme. Parolası olmayan bir hesap sayfayı kullanamaz.

Herkesin tanıdığı bir sertifika yoksa (`tls = "self-signed"`) tarayıcı uyarır, çünkü sunucunun
anahtarını tanımaz. HSTS kullanan alan adlarında, örneğin `.dev` ve `.app` ile bitenlerin hepsinde,
sayfayı hiç açmaz. termirust bundan etkilenmez.

![İki bilgisayar ve bir hesapla sunucunun sayfası](images/panel.tr.png)

## Bakım

| Komut | Ne yapar |
| --- | --- |
| `accounts` | Hesapları, kullanıcı adlarını ve kapladıkları yeri listeler |
| `disable HESAP` | Hesabı kilitler, verisini saklar; `enable` yeniden açar |
| `admin HESAP` | Hesabın sayfada diğerlerini yönetmesini sağlar; `--off` bunu geri alır |
| `delete HESAP --yes` | Hesabı ve verisini kalıcı olarak siler |
| `backup KLASÖR` | Sunucu çalışırken yeni bir klasöre kopya yazar. `--replace` eski kopyanın yerine yazar |
| `health` | Sunucu bağlantı kabul ediyorsa başarılı olur |

**Yedekler.** Kopyada veritabanı ve TLS anahtarı bulunur. İçindeki kayıtlar şifrelidir, ama
anahtarı ele geçiren biri kendini senin sunucun gibi gösterebilir. Bu yüzden yedeği gizli tut.
Docker ile, `deploy` klasöründe:

```sh
docker compose exec sync /termirust-sync backup /data/backup --replace
docker compose cp sync:/data/backup "$HOME/termirust-backup-$(date +%F-%H%M)"
```

Docker olmadan geri yüklemek için sunucuyu durdur, veri klasörünü boşalt, kopyadaki dosyaları
oraya koy ve sahibini servisin kullanıcısı yap. Docker ile:

```sh
docker compose down
docker run --rm -v deploy_data:/data -v "$HOME/termirust-backup-2026-12-27-1830:/backup:ro" busybox \
  sh -c 'test -f /backup/relay.db && rm -rf /data/* && cp /backup/* /data/ && chown -R 65532:65532 /data'
docker compose up -d
```

Bunu yalnızca güncel bir kopyayla yap: Daha yeni bir durumu görmüş bilgisayarlar eski durumu
reddeder, çünkü bu bir saldırı olabilir. Kayıtlarının hepsi bilgisayarlarda kalır. Böyle bir
durumda oralarda eşitlemeyi kapat ve yeni bir hesap kur.

**Yeni adres.** `origin` veya `tls` ayarını değiştir, `endpoint --apply` çalıştır ve sunucuyu
yeniden başlat. Verdiği kodu her bilgisayarda **Sunucu adresini değiştir** bölümüne gir. Docker
kullanıyorsan `.env` dosyasını değiştir, sonra:

```sh
docker compose down
docker compose run --rm sync endpoint --apply
docker compose up -d
```

Bu kodu kurtarma koduyla birlikte sakla. Kurtarma kodu eski adresi gösterir, bu yüzden bütün
bilgisayarlarını kaybedersen ikisi de gerekir. `endpoint` komutu onu istediğin zaman yeniden verir.

**Çalınan anahtar.** Sunucunun anahtarı veya eski bir yedeği başkasının eline geçmiş olabilirse
aynı şekilde `endpoint --new-key` çalıştır.

**Giriş anahtarı.** `sign-in.key`, kullanıcı adı ve parolayla girenlerin parolalarına aittir.
Bu dosyayı `relay.db` ile birlikte ele geçiren, parolaları bilgisayarlarının yettiği hızda
deneyebilir. Bu yüzden onu kopyadan çıkar ve başka bir yerde, örneğin bir parola yöneticisinde
sakla. Kaybolursa cihazlar eşitlenmeye devam eder, ama her parolanın bağlı bir bilgisayarda
yeniden belirlenmesi gerekir.

**Güncelleme.** Yedek al, programı değiştir veya `docker compose up -d --build` çalıştır ve
sunucuyu yeniden başlat. Eski sürümlerin verisi korunur.

## Bağlanmıyorsa

- `origin`, bilgisayarlarının kullandığı adresle birebir aynı olmalı. Port 443 değilse adreste
  port da yazmalı.
- `listen` ayarı değiştirilmedikçe sunucu yalnızca kendi makinesinden bağlantı kabul eder.
  Docker imajı tüm adresleri dinler.
- Portu güvenlik duvarında aç. Dışarıdan da eşitlemek istiyorsan modeminde yönlendir. VPN, açık
  porttan daha güvenlidir.
- Caddy dışında bir vekil sunucu yalnızca TLS 1.3'e izin vermelidir (Coolify'ınki tarayıcılara 1.2 de
  sunar). Ayrıca early data'yı kapatmalı, istemci adresi başlığını kendisi yazmalı ve 24 MiB'a
  kadar gövdeleri kabul etmeli.
  Vekil ile sunucu arasındaki yol şifreli değildir; ikisini aynı makinede ya da yalnızca onlara
  ait bir ağda tut.
