<p align="center">
  <img src="docs/images/header.tr.svg" alt="termirust, verilerin sende kalan, Rust ile yazılmış SSH istemcisi" width="640">
</p>

<p align="center"><a href="README.md">English</a> · <b>Türkçe</b></p>

termirust; Windows, macOS ve Linux için Rust ve [GPUI](https://gpui.rs) ile yazılmış açık
kaynaklı bir SSH istemcisi. Sunucularını, giriş bilgilerini ve anahtarlarını kendi
bilgisayarındaki şifreli bir kasada saklar. Bulut hizmeti ve telemetri yoktur. Birkaç bilgisayarını
aynı tutmak istersen kendi küçük eşitleme sunucunu çalıştırabilirsin. Açılışta ve günde bir kez
GitHub'a yeni sürüm olup olmadığını sorar; bunu ayarlardan kapatabilirsin.

Her gün birden çok sunucuda çalışan ve abonelikli SSH istemcilerine, tamamen kendi
bilgisayarında kalan bir alternatif arayanlar için geliştiriliyor.

> [!WARNING]
> **Proje henüz başlangıç aşamasında.** Bazı şeyler değişebilir veya bozulabilir.
> Önemli anahtar ve parolalarının bir kopyasını başka bir yerde de sakla.

![İç içe gruplarla sunucu listesi ve yanında web-1 sunucusunun sayfası](docs/images/hosts.tr.png)

<sub>Ekran görüntülerinin tamamı uygulamanın kendisinden alındı. Sunucular uydurma, bağlantılar yerel bir test sunucusuna.</sub>

## İçindekiler

- [İlkeler](#ilkeler)
- [Kurulum](#kurulum)
- [Şu an çalışanlar](#şu-an-çalışanlar)
- [Planlananlar](#planlananlar)
- [Gizli bilgilerin nasıl korunuyor?](#gizli-bilgilerin-nasıl-korunuyor)
- [Kaynak koddan derleme](#kaynak-koddan-derleme)
- [Termius'tan aktarma](#termiustan-aktarma)
- [Klavye kısayolları](#klavye-kısayolları)
- [Geliştirme](#geliştirme)
- [Katkıda bulunma](#katkıda-bulunma)
- [Lisans](#lisans)

## İlkeler

- **Önce yerel.** Her şey sunucu veya hesap olmadan çalışır. Uygulama yalnızca senin
  tanımladığın sunuculara, vekil sunuculara ve varsa kendi eşitleme sunucuna bağlanır. Bir de
  kapatmadığın sürece günde bir kez GitHub'a yeni sürüm olup olmadığını sorar.
- **Performans.** Arayüzü ekran kartı çizer; ağ, disk ve ayrıştırma işleri arayüzü
  bekletmeden ayrı yürür. Hedefler [yol haritasında](docs/ROADMAP.md#targets).
- **Güvenlik.** Bir sunucu hakkında kaydettiğin her şey, adı ve adresi dahil şifrelenir.
  Sunucunun anahtarı tanınmıyorsa veya değişmişse sen karar verene kadar bağlantı kurulmaz.

## Kurulum

En yeni sürümü [sürümler sayfasından](https://github.com/ferixinder/termirust/releases/latest) indir,
klasöre çıkar ve `termirust` programını başlat. Ayrıca bir şey kurman gerekmez.

| Sistem | Dosya |
|---|---|
| Windows, 64 bit | `termirust-…-x86_64-pc-windows-msvc.zip` |
| macOS, Apple işlemci | `termirust-…-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `termirust-…-x86_64-apple-darwin.tar.gz` |
| Linux, 64 bit | `termirust-…-x86_64-unknown-linux-gnu.tar.gz` |

- **Windows ve macOS programların yapımcısını henüz tanımıyor.** Bu yüzden ilk açılışta uyarabilir veya
  engelleyebilir. Windows'ta **Ek bilgi → Yine de çalıştır**'ı seç. macOS'ta **Sistem Ayarları →
  Gizlilik ve Güvenlik** bölümünden izin ver. Dosyaların sağlama toplamları sürüm sayfasındaki
  `SHA256SUMS` dosyasında. Bu dosya 0.4.0 sürümünden itibaren
  [minisign](https://jedisct1.github.io/minisign/) ile imzalı:
  `minisign -Vm SHA256SUMS -P RWTh46BAW2Q3VvHcy4glNJMuEmskcdyYfuMCSINvYoRHdTCRchI7A4o2`
- Linux programı Ubuntu 24.04 üzerinde derlenir. Daha eski bir sistemde açılmayabilir; orada
  [kaynak koddan derle](#kaynak-koddan-derleme).
- Yeni sürüm çıkınca termirust haber verir. 0.4.0 sürümünden itibaren **Güncelle**'yi seçmen
  yeter: sürümü indirir, imzasını denetler ve kendini değiştirir. Daha eski bir sürümden geçerken
  programı kendin değiştir. Verilerin [başka bir klasörde](#kaynak-koddan-derleme) durur.

Adı `termirust-sync` ile başlayan dosyalar [eşitleme sunucusudur](#kendi-sunucunla-eşitleme).
termirust'ı kullanmak için gerekmez.

## Şu an çalışanlar

### Sunucular ve giriş bilgileri

- **Ana sayfa** tüm sunucuları gruplarına göre gösterir. Ad, adres, grup veya etikete göre
  arama yapabilirsin. Bağlanmak için karta çift tıkla veya Enter tuşuna bas. Sekmeleri
  kapatmadan sol menüden veya komut paletinden ana sayfaya dönebilirsin.
  En son bağlandığın sunucu arama sonuçlarında da ilk sırada yer alır.
- Sunucu listesinde SSH bağlantısından sonra algılanan işletim sisteminin simgesi görünür.
- İç içe gruplar. Sunucu; giriş bilgisi, port, vekil sunucu gibi ayarları grubundan alır,
  istediğini kendisi için değiştirebilirsin.
- Etiketler, notlar ve ad, adres, grup ve etiketlerde arama.
- Birden çok sunucuda kullanılabilen girişler ve anahtarlar, OpenSSH sertifikaları dahil.
- Ed25519, RSA 4096 veya ECDSA P-256 anahtarı oluşturabilir, istersen parola koyabilirsin.
  Açık anahtarı kopyalayabilir veya POSIX kabuğu olan bir SSH sunucusuna ekleyebilirsin.
  Termirust yeni bir bağlantıda yalnızca bu anahtarla giriş yapmayı dener. Giriş başarılıysa
  eski girişini koruyarak yenisine geçebilirsin. Parola ve özel anahtar eşitleme ayarın
  bu anahtarlar için de geçerli.
- Sunucuya bağlanmak, komut parçası çalıştırmak veya bir sayfayı açmak için komut paleti.
- Yan panelde sağ tıklayarak bağlan, dosyaları aç, düzenle veya sil. Ctrl ya da Cmd ve Shift ile
  birkaç kayıt seçip hepsini birden silebilirsin. Bir grup, içindeki her şeyle birlikte silinebilir.

![Yan panelde web-2 sunucusunun menüsü](docs/images/menu.tr.png)

### SSH ve terminal

- HTTP(S) bağlantılarını görmek ve açmak için Ctrl (macOS’ta Cmd) tuşunu basılı tut. OSC 8 etiketleri açılmadan önce gerçek adresi gösterir.
- Terminal geçmişinde büyük küçük harf ayrımı olmadan ara. Enter ve Shift+Enter ile sonuçlar arasında gez, Escape ile kapat.
- Ayarlardan terminal yazı tipini ve boyutunu seçebilir veya Ctrl+tekerlek (macOS’ta Cmd+tekerlek) ile yakınlaştırabilirsin.
- Parola, anahtar, sertifika veya SSH agent ile giriş. Sunucunun sorduğu tek kullanımlık kod
  gibi sorular da yanıtlanabilir.
- Art arda birden çok atlama sunucusu; SOCKS5, HTTP ve komut tabanlı vekil sunucular.
- Sunucu veya grup bazında agent yönlendirme, canlı tutma ve ortam değişkenleri. Eski
  algoritmalar, sen bir sunucu veya grup için izin vermedikçe kapalıdır.
- Sekmelerde SSH ve yerel terminaller; gerçek renk, metin seçme ve geriye kaydırma. Kopan
  bağlantıyı tek tıkla yeniden kurabilirsin.
- Telnet sunucuları ve seri porttaki cihazlar; hız, eşlik ve akış denetimi ayarlanabilir.
  Komut paletinden break gönderebilirsin. Telnet şifreli değildir.

![web-1 sunucusuna bağlı, renkli komut çıktıları gösteren terminal](docs/images/terminal.tr.png)

- Mosh, SSH üzerinden `mosh-server` başlatır ve aynı adrese UDP ile bağlanır. Sunucuda
  60000–61000 UDP portlarına izin ver. Gruplardan devralınanlar dahil vekil ve ara
  sunucular desteklenmez. Sekiz saniye yanıt gelmezse terminalde uyarı görünür.

### Bölünmüş görünüm ve toplu yazma

Bir sekmeyi sağa veya aşağı istediğin kadar bölebilirsin. Toplu yazmayı açtığında yazdıkların
sekmedeki tüm terminallere gider. Açık olduğunu sarı çizgilerden anlarsın.

İki sunucuyu yan yana görmek için birinin sekmesini diğerinin terminaline sürükle. Renklenen
yarı nereye yerleşeceğini gösterir: sol, sağ, üst veya alt. Başka bir sekmenin üstüne de
bırakabilirsin. Başlık çubuğundaki bir düğme terminali yeniden kendi sekmesine taşır. Orta
fare tuşu sekmeyi kapatır.

![Üç terminale bölünmüş bir sekme; hostname ve uptime komutları hepsine birden yazılmış](docs/images/split.tr.png)

### Çalışma alanı şablonları

Açık sekmelerini ve bölünmüş düzenini bir adla şifreli kasa kaydı olarak sakla. Şablonlar
yalnızca sunucu kimliklerini tutar; parola veya terminal içeriği saklamaz. Şablonları
**Şablonlar** bölümünden veya komut paletinden yeniden aç, adlandır ya da sil. Silinmiş
sunucular şablon açılırken uyarı gösterilerek atlanır.

### Dosyalar

- Yan yana iki panel; her birinde bu bilgisayar veya bir sunucu açılabilir. Dosya ve klasörleri
  düğmelerle ya da sürükleyerek kopyala, masaüstünden dosya bırak.
- Yeniden adlandır, sil, klasör oluştur, izinleri değiştir. Küçük metin dosyaları yerleşik
  düzenleyicide açılır.
- Kopyalamanın ilerlemesi görünür ve iptal edilebilir. Bir dosyanın yerine yenisi
  yazılmadan önce termirust sorar.

### Port yönlendirme

Yerel, uzak ve dinamik (SOCKS) yönlendirmeler terminal açmadan çalışır. Hangilerinin etkin
olduğunu listede görürsün.

![Üçü etkin port yönlendirmelerinin listesi ve yanında PostgreSQL yönlendirmesinin ayarları](docs/images/forwards.tr.png)

### Komut parçaları ve oturum kayıtları

- Seçilen SSH sunucularında veya gruplarda komut çalıştır, komutu bir kez onayla ve sonuçları
  incele. Sekmeyi kapatmak veya kasayı kilitlemek işlemi iptal eder.
- `{{ad}}` veya `{{ad=değer}}` içeren komutları önizle. Düz parantez için `\{{` kullan.
  Varsayılan değer eksikse başlangıç komutu atlanır.
- Sık kullandığın komutları kaydet, paketlere ayır ve terminalde çalıştır. İstersen biri
  bağlanınca kendiliğinden çalışsın.
- Oturumları sunucu veya grup bazında kaydet. Kayıt başta kapalıdır, kayıtlar şifrelenir.

### Kendi sunucunla eşitleme

Sunucuların, grupların, giriş bilgilerin, anahtarların, proxy'lerin, port yönlendirmelerin ve komut
parçaların tüm bilgisayarlarında aynı kalır. Seri bağlantılar, çalışma alanı
şablonları, komut geçmişi ve oturum kayıtları bulundukları bilgisayarda kalır. Sunucuların
anahtarlarını da her bilgisayar kendisi doğrular.

Sunucuyu VPS'te, evde veya NAS'ta, alan adıyla ya da alan adı olmadan kendin
çalıştırırsın. Ayarlardan kurana kadar kapalıdır.

- Her şey bilgisayarından çıkmadan şifrelenir. Sunucu içeriği okuyamaz.
- Kapatmadığın sürece parolalar ve özel anahtarlar da eşitlenir.
- Yeni bilgisayar sunucunun adresi, bir kullanıcı adı ve parolayla giriş yapar ve her şeyi hemen
  alır; bunu ilk açılışta da yapabilirsin. Başka bir bilgisayardan alınan kodla da eklenebilir.
- Tüm sunucuları veya yalnızca seçtiklerini eşitle. Sağ tık menüsündeki **Yalnızca bu
  bilgisayarda** bir sunucuyu veya grubu diğer bilgisayarlara göndermez.
- Bir kayıt iki bilgisayarda birden değiştiyse hangisinin kalacağını sen seçersin.
- Bir bilgisayarı istediğin an çıkarabilirsin. Artık yeni bir şey almaz ve termirust'ın kilidi
  açıkken sunucuya ilk ulaştığında eşitlenen sunucuları, girişleri ve komut parçalarını siler. Bir
  hırsız bunu engelleyebilir, bu yüzden çalınma durumunda parolalarını ve SSH
  anahtarlarını değiştir.
- Hiç bilgisayarın kalmazsa kurtarma kodu eşitlenen verileri geri getirir.

![Sunucu adresi, kullanıcı adı ve parolayla ilk açılış sayfası](docs/images/signin.tr.png)

Eşitleme sunucusunun kendi sayfası da var. Adresini tarayıcıda aç, aynı kullanıcı adı ve parolayla
girip bilgisayarlarını gör ve kilitle. Yönetici, hesapları da orada yönetir. Sayfada kimse kayıtlı
sunucuları veya parolaları göremez.

![İki bilgisayar ve bir hesapla eşitleme sunucusunun sayfası](docs/images/panel.tr.png)

Kurulum için [Kendi eşitleme sunucunu çalıştır](docs/SELF-HOSTING.tr.md) rehberine bak.

### Yerel otomatik tamamlama

Komut ekranda göründüğünde geçmişten, tek satırlık komut parçalarından ve yerleşik
komutlardan öneriler gelir. Öneriler imlecin yanında açılır. Tab ilkini ekler,
istersen birine tıkla. Ctrl+Shift+Space ile listeye odaklanıp ok tuşlarıyla seçebilirsin.
Escape listeyi kapatır, ondan sonra Tab yine kabuğa gider. Öneri eklemek komutu çalıştırmaz.

Geçmiş kasada şifreli tutulur. **Ayarlar** sayfasından geçmişi temizleyebilir veya
otomatik tamamlamayı ve geçmiş kaydını kapatabilirsin. Başında boşluk olan komutlar
kaydedilmez. Komut satırına gizli bilgi yazma. Ekran ve içerik denetimleri her gizli
bilgiyi tanıyamaz.

### Görünüm ve dil

Uygulama varsayılan olarak sistem temasını izler. Ayarlar’dan Açık, Koyu, Dracula, Nord,
Tokyo Night, One Dark, Gruvbox Dark, Catppuccin Mocha, Catppuccin Latte, Solarized Dark
veya Solarized Light temasını seçebilirsiniz. Açık terminaller de hemen güncellenir.

Arayüz Türkçe ve İngilizce kullanılabilir.

![Açık temada bağlı bir terminal](docs/images/light.tr.png)

![Tema, dil, kısayol ve güncelleme bölümleriyle ayarlar sayfası](docs/images/settings.tr.png)

<details>
<summary>Aynı uygulamanın İngilizcesi</summary>

![İngilizce arayüzde sunucu listesi ve sunucu sayfası](docs/images/hosts.png)

</details>

## Planlananlar

- Windows Hello ve Secure Enclave anahtarları
- Yetkilendirmeli ortak kasalar

Tüm aşamalar [yol haritasında](docs/ROADMAP.md) (İngilizce).

## Gizli bilgilerin nasıl korunuyor?

- **Her kayıt ayrı ayrı şifrelenir.** Bunun için XChaCha20-Poly1305 ve rastgele üretilen
  256 bitlik bir anahtar kullanılır. Yalnızca parolalar ve anahtarlar değil; sunucu adları,
  adresler, notlar ve komut parçaları da şifrelidir.
- **Ana parola yoksa** bu anahtarı ikinci bir anahtar korur. O da Windows Kimlik Bilgileri
  Yöneticisi'nde, macOS anahtar zincirinde veya Linux'ta Secret Service'te durur.
- **Ana parola varsa** koruyan anahtar Argon2id ile (64 MiB, 3 geçiş) paroladan türetilir;
  sistemin anahtar kasası tek başına artık yetmez. Kasayı istediğin an kilitleyebilirsin.
  Parola değiştiğinde kasanın anahtarı da yenilenir ve bütün kayıtlar yeniden şifrelenir.
- **Oturum kayıtları** ayrı dosyalardır. Her birinin kendi anahtarı vardır ve bu anahtar
  kasada durur.
- **Eşitlenen veriler** yalnızca bilgisayarlarında bulunan anahtarlarla şifrelenir ve imzalanır.
  Değiştirilen veya sahte bir kayıt fark edilir. En yeni değişiklikleri bir bilgisayardan saklayan
  bir sunucu ise fark edilmeyebilir. Sunucu; cihaz
  sayısını, boyutları, zamanları ve IP adreslerini görür. Protokolün ayrıntıları
  [`docs/SYNC.md`](docs/SYNC.md) dosyasında (İngilizce).
- **Terminal çıktısına güvenilmez.** Sunucudaki programlar panonu okuyamaz ve değiştiremez.
  Yapıştırdığın metindeki kontrol karakterleri temizlenir.

Korumanın sınırları:

- Unutulan ana parola kurtarılamaz.
- Ana parola yoksa sistemdeki kullanıcı hesabına erişebilen herkes kasayı açabilir.
- Kasa dosyasını değiştirebilen biri kayıt silebilir veya dosyanın eski bir kopyasını geri
  koyabilir; ama anahtar olmadan kayıtları okuyamaz ve sahte kayıt üretemez.
- Tema, dil, otomatik tamamlama tercihi ve özel kısayollar şifrelenmeden `settings.json`
  dosyasında durur.

Ayrıntılar [`crates/vault`](crates/vault/src) içinde.

## Kaynak koddan derleme

Git ve [rustup](https://rustup.rs) gerekir. Kullanılacak Rust sürümü
[`rust-toolchain.toml`](rust-toolchain.toml) dosyasında sabittir. rustup bu sürümü
kendiliğinden kurmazsa depo klasöründe `rustup toolchain install` komutunu çalıştır.

**1. Sistemin için gerekenleri kur**

- **Windows:** Visual Studio Build Tools ve içindeki “C++ ile masaüstü geliştirme” iş yükü.
- **macOS:** Xcode komut satırı araçları: `xcode-select --install`
- **Linux:** Aşağıdaki kütüphaneler. CI, Ubuntu 24.04 kullanır; diğer dağıtımlarda paket
  adları farklıdır. Ayrıca bir C derleyicisi gerekir, örneğin `build-essential` paketinden.

  ```sh
  sudo apt-get install --no-install-recommends \
    libasound2-dev libfontconfig-dev libfreetype-dev libssl-dev libudev-dev \
    libvulkan1 libwayland-dev libx11-xcb-dev libxcb1-dev libxkbcommon-dev \
    libxkbcommon-x11-dev
  ```

  [`.github/linux-deps.sh`](.github/linux-deps.sh) aynı listeyi kurar. Ana parola
  belirlenmediği sürece termirust'ın çalışması için GNOME Keyring veya KWallet gibi bir
  Secret Service de gerekir.

**2. Derle ve başlat**

```sh
git clone https://github.com/ferixinder/termirust.git
cd termirust
cargo run --release
```

Program `target/release/termirust` konumunda oluşur (Windows'ta `termirust.exe`). İlk derleme
biraz uzun sürer.

**Veriler nerede?**

| Sistem | Klasör |
|---|---|
| Windows | `%APPDATA%\termirust` |
| macOS | `~/Library/Application Support/termirust` |
| Linux | `$XDG_DATA_HOME/termirust` veya `~/.local/share/termirust` |

termirust'ı ayrı ve boş bir profille denemek için `TERMIRUST_DIR` değişkenine başka bir
klasör ver.
termirust'ı tekrar başlattığında o profilin açık penceresi öne gelir.

## Şifreli yedekler

**Ayarlar** sayfasında kasayı ayrı bir parolayla dosyaya yedekle. Geri yüklemek için
dosyayı seçip bu parolayı gir. Mevcut kayıtlar değişmez. Parolayı güvenli bir yerde
sakla. Oturum kayıt dosyalarını ayrıca kopyalaman gerekir.

## Diğer kaynaklardan aktarma

**Ayarlar** sayfasından yerel yapılandırma ve bilinen sunucular için OpenSSH'yi, kayıtlı
oturumlar için PuTTY'yi veya bir UTF-8 CSV dosyasını seç. CSV'de `address` sütunu zorunlu,
`name`, `port`, `username`, `password`, `group` ve `tags` isteğe bağlıdır. Aktarma sonrası
atlanan kayıt sayılarını kontrol et. Parola içeren CSV dosyalarını gizli tut.

## Termius'tan aktarma

Termius masaüstü uygulaması aynı bilgisayarda kurulu ve oturumun açıksa
**Ayarlar → Termius'tan aktar** yolunu izle.

- Sunucular, gruplar, etiketler, girişler, anahtarlar, bilinen sunucular, port
  yönlendirmeleri, vekil sunucular ve komut parçaları aktarılır.
- Termius'un verileri yalnızca okunur, değiştirilmez ve hiçbir şey bilgisayarından çıkmaz.
  Verilerin anahtarı sistemin anahtar kasasından okunduğu için sistem senden izin isteyebilir.
- Yeniden aktardığında yalnızca yeni kayıtlar eklenir. termirust'ta yaptığın değişiklikler
  olduğu gibi kalır.
- Okunamayan kayıtlar atlanır. Kaç kaydın atlandığı gösterilir; sonuca güvenmeden önce
  kontrol et.

termirust bağımsız bir projedir, Termius ile bir bağlantısı yoktur.

## Klavye kısayolları

Herhangi bir kısayolu sol çubuktaki **Klavye kısayolları** sayfasından, **Ayarlar**
içinden veya komut paletinden değiştirebilirsin. Çakışmalar gösterilir, atanmamış tuşların
terminale ulaşması için tek harf gibi kullanılamayan birleşimler reddedilir ve tek bir
kısayolu ya da tümünü varsayılana sıfırlayabilirsin.

| İşlem | Windows / Linux | macOS |
|---|---|---|
| Web bağlantısını aç | Ctrl+Tıkla | Cmd+Tıkla |
| Terminalde ara | Ctrl+Shift+F | Cmd+F |
| Büyüt / küçült / sıfırla | Ctrl+Plus / Ctrl+Minus / Ctrl+0 | Cmd+Plus / Cmd+Minus / Cmd+0 |
| Komut paleti | Ctrl+Shift+P | Cmd+K |
| Yeni yerel terminal | Ctrl+Shift+T | Cmd+T |
| Terminali kapat | Ctrl+Shift+W | Cmd+W |
| Sağa / aşağı böl | Ctrl+Shift+D / Ctrl+Shift+S | Cmd+D / Cmd+Shift+D |
| Sekmedeki sonraki terminal | Ctrl+Shift+N | Cmd+] |
| Toplu yazmayı aç / kapat | Ctrl+Shift+I | Cmd+Shift+I |
| Yan paneli göster / gizle | Ctrl+Shift+B | Cmd+B |
| Ayarlar | Ctrl+, | Cmd+, |
| Kopyala / yapıştır | Seçim varken Ctrl+C, Ctrl+Shift+C / Ctrl+Shift+V | Cmd+C / Cmd+V |
| Seçimi kopyala veya yapıştır | Sağ tık | Sağ tık |
| Terminal menüsü | Shift+sağ tık | Shift+sağ tık |
| Otomatik tamamlama önerilerine odaklan | Ctrl+Shift+Space | Ctrl+Shift+Space |
| Bir sayfa kaydır | Shift+PageUp / Shift+PageDown | Shift+PageUp / Shift+PageDown |

Çift tıklama bir sunucuya bağlanır, şablonu açar, komut parçasını çalıştırır veya port
yönlendirmesini başlatıp durdurur.

## Geliştirme

### Proje yapısı

| Crate | Görevi |
|---|---|
| [`crates/app`](crates/app) | GPUI uygulaması |
| [`crates/ssh`](crates/ssh) | SSH bağlantıları, giriş, atlama sunucuları, vekil sunucular ve port yönlendirme |
| [`crates/files`](crates/files) | Yerel ve SFTP dosya erişimi ile kopyalama |
| [`crates/terminal`](crates/terminal) | Arayüzden bağımsız terminal öykünmesi ve yerel kabuklar |
| [`crates/vault`](crates/vault) | Şifreli depolama, oturum kayıtları ve yedekler |
| [`crates/import`](crates/import) | Termius, OpenSSH, PuTTY ve CSV'den içe aktarma |
| [`crates/complete`](crates/complete) | Yerel öneriler ve komut geçmişi |
| [`crates/mosh`](crates/mosh) | UDP üzerinden Mosh |
| [`crates/console`](crates/console) | Seri port ve Telnet bağlantıları |
| [`crates/sync-protocol`](crates/sync-protocol) | Eşitlemenin şifreleme, imza ve kayıt biçimleri |
| [`crates/sync-client`](crates/sync-client) | Kasayı diğer bilgisayarlarla birleştiren istemci |
| [`crates/sync-server`](crates/sync-server) | Eşitleme sunucusu `termirust-sync` |
| [`crates/i18n`](crates/i18n) | İngilizce ve Türkçe metinler |

### Testler ve denetimler

CI şu denetimleri çalıştırır:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

Sonuncusu için [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) gerekir. Bağımlılıkları
bilinen güvenlik açıkları, lisans ve kaynak yönünden denetler.

### Sürüm yayımlama

Windows, macOS ve Linux için hazır programlar
[sürümler sayfasında](https://github.com/ferixinder/termirust/releases). Yeni bir sürüm yayımlamak için `Cargo.toml` içindeki sürümü güncelle,
`Cargo.lock` da güncellensin diye `cargo check --workspace` çalıştır,
`CHANGELOG.md` dosyasına o sürümün bölümünü ekle, birleştir, `main` dalındaki CI'ın geçmesini bekle ve `vX.Y.Z` etiketini gönder.
Tüm platformlarda derleme bitince depo sahibinin iş akışı sayfasında imzalamaya izin vermesi gerekir.
Sürüm ancak ondan sonra yayımlanır.

Güncellemeler ve `SHA256SUMS` minisign ile imzalanır. Açık anahtar
[`crates/app/assets/release.pub`](crates/app/assets/release.pub) dosyasında, gizli anahtar GitHub'daki
korumalı `release` ortamındadır. Çatalladığın bir depoda ikisini ve
[`updates.rs`](crates/app/src/updates.rs) içindeki adresleri değiştir.

## Katkıda bulunma

Hata bildirimleri, fikirler ve pull request'ler memnuniyetle karşılanır. Güvenlik sorunlarını
herkese açık bir kayıtla değil, [SECURITY.md](SECURITY.md) dosyasında anlatıldığı gibi bildir.

- Büyük değişikliklerden önce bir issue aç, yönü birlikte belirleyelim. Sırada ne olduğunu
  [yol haritasında](docs/ROADMAP.md) görebilirsin.
- Pull request açmadan önce yukarıdaki denetimleri çalıştır.
- Arayüz metinleri [`crates/i18n/locales`](crates/i18n/locales) içinde, İngilizce ve Türkçe
  olarak durur. Dillerden birinde metin eksikse bir test başarısız olur.
- Bağımlılıkların lisansı izin verici olmalı. GPL lisanslı kod kullanılamaz.
- Issue, test ve ekran görüntülerine gerçek sunucu adı, adres, anahtar veya parola koyma.
- `README.md` ve `README.tr.md` dosyalarını birlikte güncelle.

## Lisans

[Apache-2.0](LICENSE). Başkalarının çalışmalarına ait bildirimler
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) dosyasında.
