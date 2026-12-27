# Kendi eşitleme sunucunu çalıştır

[English](SELF-HOSTING.md)

`termirust-sync`, bilgisayarlarındaki kasaları aynı tutar. Tek bir veri klasörü olan küçük bir
programdır. VPS'te, evdeki bir bilgisayarda veya NAS'ta, alan adıyla ya da alan adı olmadan
çalışır.

Her şey gönderilmeden önce kendi bilgisayarında şifrelenir. Sunucu; sunucu adlarını, parolaları
ve anahtarları okuyamaz. Kaç cihazın olduğunu, IP adreslerini, ne zaman ve ne kadar veri
eşitlendiğini ise görür. Ayrıntılar [SYNC.md](SYNC.md) dosyasında (İngilizce).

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
echo "DOMAIN=sync.example.org" > .env
docker compose -f compose.domain.yaml up -d
docker compose -f compose.domain.yaml exec sync /termirust-sync enroll
```

## Docker olmadan

Programı `cargo build --release --package termirust-sync-server` ile derle. Derlenen program
`target/release/termirust-sync` konumundadır. systemd kullanan bir Linux'ta:

```sh
sudo install target/release/termirust-sync /usr/local/bin/
sudo install -m 644 deploy/termirust-sync.toml /etc/
sudo install -m 644 deploy/termirust-sync.service /etc/systemd/system/
sudo useradd --system --shell /usr/sbin/nologin termirust-sync
sudoedit /etc/termirust-sync.toml   # en azından origin
sudo systemctl enable --now termirust-sync
sudo -u termirust-sync termirust-sync --config /etc/termirust-sync.toml enroll
```

Komutları her zaman servisin kullanıcısıyla çalıştır. Aksi halde servis kendi dosyalarını
açamaz.

Windows ve macOS'ta `termirust-sync --config termirust-sync.toml serve` ile başlat. Ayarların
açıklaması [`deploy/termirust-sync.toml`](../deploy/termirust-sync.toml) dosyasında. Her ayar
`TERMIRUST_SYNC_ORIGIN` gibi bir ortam değişkeniyle de verilebilir.

## Bilgisayarlarını bağla

1. Her kişi için `enroll` çalıştır. Kod bir kez ve 15 dakika geçerlidir. Kodu alan kişi
   sunucunda hesap açabilir, bu yüzden kodu gizli bir yoldan ilet.
2. termirust'ta ayarları aç, **Eşitlemeyi kur**'u seç ve kodu gir.
3. Kurtarma kodunu sakla. Tüm bilgisayarlarını kaybedersen verilerine yalnızca onunla
   ulaşabilirsin.
4. Diğer bilgisayarlarda **Başka bir bilgisayara katıl**'ı seç. Gereken kodu ilk bilgisayardaki
   **Bilgisayar ekle** verir. İki ekrandaki kısa kodu karşılaştır.

## Bakım

| Komut | Ne yapar |
| --- | --- |
| `accounts` | Hesapları ve kapladıkları yeri listeler |
| `disable HESAP` | Hesabı kilitler, verisini saklar; `enable` yeniden açar |
| `delete HESAP --yes` | Hesabı ve verisini kalıcı olarak siler |
| `backup KLASÖR` | Sunucu çalışırken yeni bir klasöre kopya yazar |
| `health` | Sunucu bağlantı kabul ediyorsa başarılı olur |

**Yedekler.** Kopyada veritabanı ve TLS anahtarı bulunur. İçindeki kayıtlar şifrelidir, ama
anahtarı ele geçiren biri kendini senin sunucun gibi gösterebilir. Bu yüzden yedeği gizli tut.
Docker ile:

```sh
docker compose exec sync /termirust-sync backup /data/backup
docker compose cp sync:/data/backup ./backup
```

Geri yüklemek için sunucuyu durdur ve kopyayı veri klasörü olarak kullan. Bunu yalnızca güncel
bir kopyayla yap: Daha yeni bir durumu görmüş bilgisayarlar eski durumu reddeder, çünkü bu bir
saldırı olabilir. Kayıtlarının hepsi bilgisayarlarda kalır. Böyle bir durumda oralarda
eşitlemeyi kapat ve yeni bir hesap kur.

**Yeni adres veya anahtar.** `origin` ya da `tls` ayarını değiştir, `endpoint --apply` çalıştır
ve sunucuyu yeniden başlat. Verdiği kodu her bilgisayarda **Sunucu adresini değiştir** bölümüne
gir.

**Güncelleme.** Yedek al, programı değiştir veya `docker compose up -d --build` çalıştır ve
sunucuyu yeniden başlat. Eski sürümlerin verisi korunur.

## Bağlanmıyorsa

- `origin`, bilgisayarlarının kullandığı adresle birebir aynı olmalı. Port 443 değilse adreste
  port da yazmalı.
- `listen` ayarı değiştirilmedikçe sunucu yalnızca kendi makinesinden bağlantı kabul eder.
  Docker imajı tüm adresleri dinler.
- Portu güvenlik duvarında aç. Dışarıdan da eşitlemek istiyorsan modeminde yönlendir. VPN, açık
  porttan daha güvenlidir.
- Caddy dışında bir vekil sunucu kullanıyorsan yalnızca TLS 1.3'e izin vermeli, early data'yı
  kapatmalı, istemci adresi başlığını kendisi yazmalı ve 24 MiB'a kadar gövdeleri kabul etmeli.
