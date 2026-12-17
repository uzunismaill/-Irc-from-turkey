# Mr.Sword IRC Client - Terminal Sürümü (2026)
<img width="902" height="623" alt="image" src="https://github.com/user-attachments/assets/762fc796-788e-4d43-9a32-ca321fddc0dd" />


Bu proje, terminal (komut satırı) üzerinden çalışan, hacker/matrix temalı bir IRC istemcisi simülasyonu ve P2P sohbet aracıdır. Web tarayıcısı gerektirmez, doğrudan terminalinizde çalışır.


## Öncelikle Bilmen Gereken
⚠️ Arkadaşınla konuşabilmen için VirtualBox ağ ayarları köprü bağdaştırıcısını etkinleştirmelisin.⚠️

## 🌟 Özellikler

- **Gerçek Terminal Deneyimi:** Tamamen komut satırı tabanlı arayüz.
- **Hacker Teması:** Matrix tarzı akış, renkli çıktılar ve ASCII sanatları.
- **E2EE Şifreleme:** Uçtan uca şifreli (AES-GCM + ECDH SECP384R1) güvenli mesajlaşma.
- **Anahtar Doğrulama (MITM Koruması):** El sıkışma sırasında her iki tarafın aynı ortak anahtarı türettiği şifreli probe ile kanıtlanır; karşı tarafın anahtar parmak izi ekrana basılır ve farklı bir kanaldan doğrulanabilir.
- **Güvenli Mesaj Çerçeveleme:** Uzun mesajlar TCP akışında bölünse bile bozulmadan iletilir (4 baytlık uzunluk başlığı).
- **Türkçe Komutlar:** Kullanımı kolay Türkçe komut seti (`baglan`, `katil`, `sohbet` vb.).
- **P2P Sohbet:** Yerel ağ veya internet üzerinden arkadaşlarınızla güvenli sohbet imkanı.
- **Otomatik Tünelleme:** Farklı ağlardaki (NAT/CGNAT arkası) arkadaşlarınızla bağlantı kurabilmek için otomatik tünel zinciri: **bore.pub → Serveo.net → Pinggy.io**. Hiçbiri hesap gerektirmez.

## 📋 Gereksinimler

Projenin çalışması için bilgisayarınızda **Python 3.x** ve aşağıdaki kütüphanelerin yüklü olması gerekmektedir.

- Python 3.6 veya üzeri
- `cryptography` kütüphanesi
- (Opsiyonel, en güvenilir tünel için) [bore](https://github.com/ekzhang/bore) — kurulu değilse otomatik olarak Serveo/Pinggy denenir

Gerekli kütüphaneleri yüklemek için:

```bash
pip install -r requirements.txt
```

Eğer `requirements.txt` dosyasını kullanmak istemezseniz manuel olarak da yükleyebilirsiniz:

```bash
pip install cryptography
```

## 🚀 Kurulum ve Çalıştırma

1. **Projeyi İndirin:** Bu klasörü bilgisayarınıza indirin.
2. **Terminali Açın:** Klasörün içinde bir terminal veya komut satırı penceresi açın.
3. **Bağımlılıkları Yükleyin:** Yukarıdaki *Gereksinimler* bölümündeki komutu çalıştırın.
4. **Türkçe Karakter Desteği (Windows için):**
   Windows terminalinde Türkçe karakterlerin düzgün görünmesi için önce şu komutu çalıştırmanız önerilir:
   ```bash
   chcp 65001
   ```
5. **Uygulamayı Başlatın:**
   Aşağıdaki komutu yazarak uygulamayı çalıştırın:
   ```bash
   python mrsword.py
   ```

## 📖 Kullanım Kılavuzu

Uygulama açıldığında `help` veya `yardim` yazarak komut listesini görebilirsiniz.

- **`baglan`**: Simüle edilmiş bir sunucuya bağlanır.
- **`katil <kanal>`**: Bir sohbet kanalına girer (Örn: `katil #sohbet`).
- **`sohbet`**: Gerçek P2P sohbeti başlatır (Sunucu veya İstemci modunda).
- **`temizle`**: Ekranı temizler.
- **`cikis`**: Uygulamadan çıkar.

### P2P Sohbet (Gerçek Mesajlaşma)
`sohbet` komutunu kullandığınızda iki seçenek sunulur:
1. **Bağlantı Bekle (Sunucu Ol):** Arkadaşınızın size bağlanmasını beklersiniz. Size verilen IP veya Tünel adresini arkadaşınızla paylaşın.
2. **Arkadaşına Bağlan (İstemci Ol):** Arkadaşınızın size verdiği IP adresini ve portu girerek ona bağlanırsınız.

Farklı ağlardaysanız (farklı ev/mobil internet) sunucu modunda **"2. Global Ağ"** seçeneğini işaretleyin; tünel adresi otomatik olarak ekrana yazdırılır.

### Şifreleme Nasıl Çalışar?
- Bağlantı kurulduğunda her iki taraf geçici **ECDH (SECP384R1)** ana çifti üretir ve ortak anahtar yalnızca iki uçta hesaplanır (sunucu/tünel sağlaycısı anahtarı göremez).
- Ortak anahtar **HKDF-SHA256** ile türetilip **Fernet (AES-128-GCM + HMAC)** ile tüm mesajlar şifrelenir; paketi bozmaya çalışan biri HMAC nedeniyle anında reddedilir.
- El sıkışma sonrası şifreli bir **probe** mesajı ile her iki tarafın aynı anahtarı doğruladığı kanıtlanır; kanıtlanamazsa bağlantı kapatılır.
- Ekranda gösterilen **anahtar parmak izi** ile (telefondan okuyarak doğrulama) aktif MITM saldırıları tespit edilebilir.
- Not: Tünel sağlayıcısı (bore/serveo/pinggy) trafiği **şifreli haliyle** görür; içerik, mesaj boyutu ayrıntısı dışında hiçbir şey çözemez.

## ⚠️ Yasal Uyarı
Bu yazılım eğitim ve eğlence amaçlı hazırlanmıştır. Kötü amaçlı kullanımlardan geliştirici sorumlu değildir.

---
*İyi eğlenceler!*


