<div align="center">
  <img src="docs/assets/banner.svg" alt="NetKit Banner" width="100%" />

  <p>
    <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
    <a href="https://flask.palletsprojects.com/"><img src="https://img.shields.io/badge/Flask-3.0%2B-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" /></a>
    <img src="https://img.shields.io/badge/Ara%C3%A7-25%20Dahili%20Mod%C3%BCl-4F46E5?style=for-the-badge" alt="25 Araç" />
    <img src="https://img.shields.io/badge/Y%C3%B6netici%20%C4%B0zni-Gerekmez-10B981?style=for-the-badge" alt="Yönetici İzni Gerekmez" />
    <a href="https://github.com/CanOruckahya/NetKit/releases/latest"><img src="https://img.shields.io/badge/%C4%B0ndir-NetKit.exe-6366F1?style=for-the-badge&logo=windows&logoColor=white" alt="Windows EXE İndir" /></a>
    <a href="https://canoruckahya.github.io/NetKit/"><img src="https://img.shields.io/badge/Web%20Sitesi-Canl%C4%B1%20Sayfa-0F172A?style=for-the-badge" alt="Canlı Tanıtım Sayfası" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/Lisans-MIT-64748B?style=for-the-badge" alt="MIT Lisansı" /></a>
  </p>

  <p>
    <a href="README.md"><strong>🇬🇧 English</strong></a> &nbsp;|&nbsp; <strong>🇹🇷 Türkçe</strong>
  </p>

  <p>
    <a href="https://canoruckahya.github.io/NetKit/">Web Sitesi</a> •
    <a href="#ekran-g%C3%B6r%C3%BCnt%C3%BCleri">Ekran Görüntüleri</a> •
    <a href="#25-dahili-ara%C3%A7">Araçlar</a> •
    <a href="#mimari">Mimari</a> •
    <a href="#windows-i%CC%87ndirme-python-gerekmez">EXE İndir</a> •
    <a href="#kurulum--%C3%A7al%C4%B1%C5%9Ft%C4%B1rma">Kurulum</a>
  </p>
</div>

---

**NetKit**, Python, Flask, Windows `iphlpapi.dll` yerel API'leri ve sıfır harici CDN bağımlılıklı Light/Dark arayüz ile geliştirilmiş hepsi-bir-arada **Ağ Mühendisliği & Tanılama Araç Setidir**.

---

## Windows İndirme (Python Gerekmez)

> [!TIP]
> Kurulum yapmadan doğrudan çalıştırmak için [**Son GitHub Sürümünden**](https://github.com/CanOruckahya/NetKit/releases/latest) tek dosya **`NetKit.exe`** (`12.7 MB`, konsolsuz masaüstü penceresi) dosyasını indirebilir veya [**Proje Tanıtım Sayfasını**](https://canoruckahya.github.io/NetKit/) ziyaret edebilirsiniz.

---

## Ekran Görüntüleri

### IPv4 Subnet Hesaplama (Dark Tema)
![NetKit Subnet Hesaplama Dark](docs/assets/preview-subnet-dark.png)

### VLSM / Supernet Planlayıcı (Light Tema)
![NetKit VLSM Light](docs/assets/preview-vlsm-light.png)

### Oyun Sunucuları Ping Testi (Dark Tema)
![NetKit Oyun Sunucuları Dark](docs/assets/preview-game-dark.png)

---

## 25 Dahili Araç

| Kategori | Araçlar |
| :--- | :--- |
| **Genel Bakış** | **Ağ Özeti** (Genel IP/ASN, birincil ağ kartı, ağ geçidi ve DNS durumu) |
| **IP & Alt Ağ** | **IPv4 Subnet Hesaplama**, **IPv6 Subnet & EUI-64**, **VLSM & Supernet**, **Alt Ağlara Bölme**, **IP Aralığı & Eşleşme**, **IP Dönüştürücü**, **CIDR Referans Tablosu** (`/0–/32`) |
| **Tarama & Yerel Ağ** | **Ping Tarama** (canlı akış), **Port Tarama** (hazır profiller + banner), **ARP Tarama** (yerel ağ + üretici), **Ağ Arayüzleri & Yönlendirme**, **Aktif Portlar & Bağlantılar** (PID/işlem), **Wake-on-LAN** |
| **Tanılama & Performans** | **Canlı Ping Monitörü** (çoklu grafik + jitter/kayıp), **Traceroute**, **Oyun Sunucuları Ping** (26+ sunucu + özel ekleme), **Bant Genişliği & TCP BDP Hesaplayıcı** |
| **DNS, Web & Güvenlik** | **DNS Sorgulama** (UDP + DoH yedekli), **DNS Yayılım Kontrolü** (8 global sunucu), **E-posta Güvenlik Analizi** (SPF/DMARC/DKIM/MX/CAA), **SSL/TLS Sertifika**, **HTTP Güvenlik Başlıkları** (`A+–F`), **WHOIS / RDAP & Konum**, **MAC / OUI Sorgulama** |

---

## Öne Çıkan Özellikler

- **Yönetici İzni & Dil Bağımsız Çalışma**: Windows'ta `ping.exe` veya `arp -a` çıktılarını metin olarak ayrıştırmak yerine doğrudan `iphlpapi.dll` (`IcmpSendEcho`, `SendARP`, `GetAdaptersAddresses`, `GetExtendedTcpTable`) kullanır; Türkçe/İngilizce Windows farklarından etkilenmez.
- **Komut Paleti (`Ctrl+K`)**: Araçlar arasında hızlı geçiş ve yapıştırılan metne göre akıllı araç önerisi (CIDR, IP, MAC, URL, alan adı algılama).
- **Tamamen Çevrimdışı Arayüz**: Harici font veya ikon CDN'i kullanmaz; tek tıkla **TR / EN** dil, **Light / Dark** tema, favorilere sabitleme ve **JSON / CSV** dışa aktarma sunar.

---

## Mimari

```mermaid
flowchart LR
    L["Başlatıcı (launch.py / NetKit.exe)"] --> F["Flask API & SSE Sunucusu (netkit/app.py)"]
    F --> C1["IP & Bant Genişliği (ip_calc.py)"]
    F --> C2["Windows ctypes Motoru (win_net.py / iphlpapi.dll)"]
    F --> C3["Eşzamanlı SSE Tarayıcılar (scanner.py)"]
    F --> C4["RFC 1035 DNS Wire + DoH (dns_wire.py)"]
    F --> C5["SSL / HTTP / RDAP / GeoIP (web_sec.py)"]
    F --> C6["OUI & Wake-on-LAN (mac_wol.py)"]
    F --> UI["Sıfır-CDN Sade Web / Masaüstü Arayüz (TR / EN)"]
```

---

## Kurulum & Çalıştırma

```bash
git clone https://github.com/CanOruckahya/NetKit.git
cd NetKit
pip install -r requirements.txt
python launch.py
```

---

## Windows `.exe` Derleme

```bash
pip install pyinstaller pillow
python build_exe.py
```

Tek dosya çalıştırılabilir uygulama `dist/NetKit.exe` konumunda oluşturulur.

---

## Testler

```bash
python -m unittest discover -s tests -v
```
