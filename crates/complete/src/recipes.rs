//! Whole commands for everyday server work. They only read, or do what they plainly say.
//! Nothing here deletes files, restarts a computer or needs a value filled in.

type Recipe = (&'static str, &'static str, &'static str);

/// Recipes that go on from the typed line, also after `sudo`.
pub(crate) fn matches(line: &str) -> impl Iterator<Item = (&'static str, Recipe)> {
    let typed = line.strip_prefix("sudo ").unwrap_or(line);
    RECIPES.iter().filter_map(move |&recipe| {
        // One letter says too little about a whole command.
        let rest = recipe.0.strip_prefix(typed).filter(|_| typed.len() > 1)?;
        (!rest.is_empty()).then_some((rest, recipe))
    })
}

pub(crate) const RECIPES: &[Recipe] = &[
    (
        "df -hT",
        "Disk space with file system types",
        "Dosya sistemi türleriyle disk alanı",
    ),
    ("df -i", "Free inodes", "Boş inode sayısı"),
    (
        "du -sh ./* | sort -h",
        "Sizes in this folder, largest last",
        "Bu klasördekilerin boyutu, en büyüğü sonda",
    ),
    (
        "du -xh --max-depth=1 / | sort -h",
        "What fills the system disk",
        "Sistem diskini ne dolduruyor",
    ),
    ("free -h", "Free memory", "Boş bellek"),
    (
        "lsblk -f",
        "Disks and file systems",
        "Diskler ve dosya sistemleri",
    ),
    (
        "ps aux --sort=-%mem | head",
        "What uses the most memory",
        "En çok bellek kullananlar",
    ),
    (
        "ps aux --sort=-%cpu | head",
        "What uses the most CPU",
        "En çok işlemci kullananlar",
    ),
    ("uname -a", "Kernel and architecture", "Çekirdek ve mimari"),
    (
        "cat /etc/os-release",
        "Which system this is",
        "Bu hangi sistem",
    ),
    (
        "hostnamectl status",
        "Computer name and system",
        "Bilgisayar adı ve sistem",
    ),
    (
        "timedatectl status",
        "Time, zone and clock sync",
        "Saat, dilim ve saat eşitlemesi",
    ),
    (
        "uptime -p",
        "How long it has been running",
        "Ne kadar süredir açık",
    ),
    ("last -n 20", "Recent logins", "Son oturum açmalar"),
    (
        "ss -tulpn",
        "Listening ports and their programs",
        "Dinleyen portlar ve programları",
    ),
    (
        "ss -tn state established",
        "Open connections",
        "Açık bağlantılar",
    ),
    (
        "ip -brief address",
        "Addresses in short",
        "Adresler, kısaca",
    ),
    (
        "ip route show default",
        "Default gateway",
        "Varsayılan ağ geçidi",
    ),
    (
        "ping -c 4 1.1.1.1",
        "Is the internet reachable",
        "İnternete çıkış var mı",
    ),
    (
        "curl -s https://ifconfig.me",
        "Public IP address, asks ifconfig.me",
        "Dış IP adresi, ifconfig.me'ye sorar",
    ),
    (
        "systemctl --failed",
        "Services that failed",
        "Hata veren hizmetler",
    ),
    (
        "systemctl list-units --type=service --state=running",
        "Running services",
        "Çalışan hizmetler",
    ),
    (
        "systemctl list-timers --all",
        "Scheduled timers",
        "Zamanlanmış görevler",
    ),
    (
        "journalctl -p err -b",
        "Errors since the last boot",
        "Son açılıştan beri hatalar",
    ),
    (
        "journalctl -f",
        "Follow the system log",
        "Sistem günlüğünü izle",
    ),
    (
        "journalctl -xe",
        "Latest messages with explanations",
        "Son iletiler, açıklamalarıyla",
    ),
    (
        "journalctl --since today",
        "Messages of today",
        "Bugünün iletileri",
    ),
    (
        "journalctl --disk-usage",
        "Space the logs take",
        "Günlüklerin kapladığı yer",
    ),
    (
        "dmesg -T | tail -n 50",
        "Latest kernel messages",
        "Son çekirdek iletileri",
    ),
    ("tail -f /var/log/syslog", "Follow syslog", "syslog'u izle"),
    (
        "tail -f /var/log/nginx/error.log",
        "Follow nginx errors",
        "nginx hatalarını izle",
    ),
    (
        "tail -f /var/log/nginx/access.log",
        "Follow nginx requests",
        "nginx isteklerini izle",
    ),
    (
        "nginx -t",
        "Check the nginx configuration",
        "nginx yapılandırmasını denetle",
    ),
    (
        "apachectl configtest",
        "Check the Apache configuration",
        "Apache yapılandırmasını denetle",
    ),
    (
        "sshd -t",
        "Check the SSH server configuration",
        "SSH sunucusu yapılandırmasını denetle",
    ),
    (
        "certbot certificates",
        "Certificates and their end dates",
        "Sertifikalar ve bitiş tarihleri",
    ),
    (
        "crontab -l",
        "Show scheduled jobs",
        "Zamanlanmış işleri göster",
    ),
    (
        "apt update && apt upgrade",
        "Update all Debian packages",
        "Tüm Debian paketlerini güncelle",
    ),
    (
        "apt list --upgradable",
        "Packages with updates",
        "Güncellemesi olan paketler",
    ),
    (
        "dnf check-update",
        "Packages with updates",
        "Güncellemesi olan paketler",
    ),
    (
        "docker ps -a",
        "All containers, also stopped ones",
        "Duranlar dahil tüm konteynerler",
    ),
    (
        "docker stats --no-stream",
        "Load of the containers",
        "Konteynerlerin yükü",
    ),
    (
        "docker system df",
        "Space Docker takes",
        "Docker'ın kapladığı yer",
    ),
    (
        "docker compose up -d",
        "Start the project in the background",
        "Projeyi arka planda başlat",
    ),
    (
        "docker compose up -d --build",
        "Build and start the project",
        "Projeyi derle ve başlat",
    ),
    (
        "docker compose logs -f --tail 100",
        "Follow the project's logs",
        "Projenin günlüklerini izle",
    ),
    (
        "docker compose pull && docker compose up -d",
        "Update the project",
        "Projeyi güncelle",
    ),
    (
        "kubectl get pods -A",
        "Pods in all namespaces",
        "Tüm ad alanlarındaki podlar",
    ),
    (
        "kubectl get nodes -o wide",
        "Nodes with details",
        "Düğümler, ayrıntılı",
    ),
    (
        "kubectl get events --sort-by=.lastTimestamp",
        "Latest events",
        "Son olaylar",
    ),
    (
        "kubectl config get-contexts",
        "Known clusters",
        "Tanımlı kümeler",
    ),
    (
        "git log --oneline --graph --all",
        "History of all branches as a graph",
        "Tüm dalların geçmişi, çizimle",
    ),
    (
        "git diff --staged",
        "What the next commit has",
        "Sonraki kayda girecekler",
    ),
    (
        "git pull --rebase",
        "Get changes, put yours on top",
        "Değişiklikleri al, seninkileri üste koy",
    ),
    (
        "git branch -vv",
        "Branches and what they follow",
        "Dallar ve izledikleri",
    ),
    (
        "git remote -v",
        "Addresses of the remotes",
        "Uzak depoların adresleri",
    ),
    (
        "find . -type f -size +100M",
        "Files over 100 MB",
        "100 MB'tan büyük dosyalar",
    ),
    (
        "find . -type f -mtime -1",
        "Files changed in the last day",
        "Son bir günde değişen dosyalar",
    ),
    (
        "ls -lah",
        "All files with sizes",
        "Tüm dosyalar, boyutlarıyla",
    ),
    (
        "ls -lt | head",
        "Files changed last",
        "En son değişen dosyalar",
    ),
    (
        "ufw status numbered",
        "Firewall rules with numbers",
        "Numaralı güvenlik duvarı kuralları",
    ),
    (
        "python3 -m http.server",
        "Share this folder over HTTP",
        "Bu klasörü HTTP ile paylaş",
    ),
    (
        "python3 -m venv .venv",
        "New Python environment",
        "Yeni Python ortamı",
    ),
    (
        "pm2 logs --lines 100",
        "Logs of the pm2 programs",
        "pm2 programlarının günlükleri",
    ),
    (
        "tmux new-session -A -s main",
        "Open or return to a session",
        "Oturum aç veya ona dön",
    ),
    (
        "Get-ComputerInfo -Property OsName, OsVersion, OsUptime",
        "Windows version and uptime",
        "Windows sürümü ve açık kalma süresi",
    ),
    (
        "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
        "What used the most CPU",
        "En çok işlemci kullananlar",
    ),
    (
        "Get-Service | Where-Object Status -eq Running",
        "Running Windows services",
        "Çalışan Windows hizmetleri",
    ),
    (
        "Get-NetTCPConnection -State Listen",
        "Listening ports",
        "Dinleyen portlar",
    ),
    (
        "Get-NetIPAddress -AddressFamily IPv4",
        "IPv4 addresses",
        "IPv4 adresleri",
    ),
    (
        "Get-PSDrive -PSProvider FileSystem",
        "Drives and free space",
        "Sürücüler ve boş alan",
    ),
];
