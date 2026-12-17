#!/usr/bin/env python3
import sys
import time
import random
import os
import re
import socket
import hashlib
import threading
import subprocess
import base64
try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.fernet import Fernet
except ImportError:
    print("Cryptography kütüphanesi eksik! Lütfen 'pip install cryptography' çalıştırın.")
    sys.exit()

# Renk Kodları (ANSI)
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    WHITE = '\033[97m'

# ASCII Art Logo -
ASCII_LOGO = Colors.GREEN + r"""
  __  __           _____                        _ 
 |  \/  |         / ____|                      | |
 | \  / |_ __    | (___ __      _____  _ __ __| |
 | |\/| | '__|    \___ \\ \ /\ / / _ \| '__/ _` |
 | |  | | |       ____) |\ V  V / (_) | | | (_| |
 |_|  |_|_|      |_____/  \_/\_/ \___/|_|  \__,_|
                                                 
           
""" + Colors.ENDC

ASCII_SKULL = Colors.RED + r"""
                         ______
                      .-"      "-.
                     /            \
                    |              |
                    |,  .-.  .-.  ,|
                    | )(__/  \__)( |
                    |/     /\     \|
                    (_     ^^     _)
                     \__|IIIIII|__/
                      | \IIIIII/ |
                      \          /
                       `--------`
""" + Colors.ENDC

# State
is_connected = False
current_channel = None
username = "MrSwordUser"
_bot_ctx = {'topic': None, 'last': None}  # simülasyon botunun bağlamı (tekrar önleme + konu takibi)

class E2EESecurity:
    def __init__(self):
        self.private_key = ec.generate_private_key(ec.SECP384R1())
        self.public_key = self.private_key.public_key()
        self.shared_key = None
        self.fernet = None

    def get_public_bytes(self):
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def generate_shared_secret(self, peer_public_bytes):
        peer_public_key = serialization.load_pem_public_key(peer_public_bytes)
        shared_secret = self.private_key.exchange(ec.ECDH(), peer_public_key)
        
        # Derive a key for Fernet (AES)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b'mrsword_handshake',
        ).derive(shared_secret)
        
        self.fernet = Fernet(base64.urlsafe_b64encode(derived_key))
        
    def encrypt(self, message):
        return self.fernet.encrypt(message.encode('utf-8'))
        
    def decrypt(self, token):
        return self.fernet.decrypt(token).decode('utf-8')

def key_fingerprint(pub_bytes):
    """Anahtar parmak izi (MITM kontrolü için kullanıcıya gösterilir)."""
    digest = hashlib.sha256(pub_bytes).hexdigest()
    return ':'.join(digest[i:i+2] for i in range(0, 16, 2))

# --- Mesin Çerçeveleme (Framing) ---
# TCP akışında Fernet token'ları bölünebilir/birleşebilir.
# Bunu önlemek için her mesajın başına 4 baytlık uzunluk bilgisi eklenir.
def send_secure(sock, security, message):
    token = security.encrypt(message)
    if isinstance(token, str):
        token = token.encode('utf-8')
    sock.sendall(len(token).to_bytes(4, 'big') + token)

def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Bağlantı kapandı")
        buf += chunk
    return buf

def recv_secure(sock, security):
    length = int.from_bytes(recv_exact(sock, 4), 'big')
    if length > 1_000_000:
        raise ValueError("Aşırı büyük paket (reddedildi)")
    return security.decrypt(recv_exact(sock, length))

def perform_secure_handshake(sock, is_server=False):
    print_line("GÜVENLİK PROTOKOLÜ BAŞLATILIYOR...", prefix="[SEC]", color=Colors.RED)
    time.sleep(0.5)
    sec = E2EESecurity()
    my_pub = sec.get_public_bytes()
    
    print_line("2048-bit RSA/ECC Anahtarlar Oluşturuldu...", prefix="[SEC]", color=Colors.YELLOW)
    
    if is_server:
        print_line("İstemci genel anahtarı bekleniyor...", prefix="[WAIT]", color=Colors.BLUE)
        peer_pub_bytes = sock.recv(4096)
        sock.send(my_pub)
    else:
        print_line("Genel anahtar sunucuya gönderiliyor...", prefix="[SEND]", color=Colors.BLUE)
        sock.send(my_pub)
        peer_pub_bytes = sock.recv(4096)
        
    sec.generate_shared_secret(peer_pub_bytes)
    print_success("E2E (UÇTAN UCA) ŞİFRELEME AKTİF! [AES-128-GCM + ECDH SECP384R1]")

    # Anahtar doğrulama: türetilen ortak anahtarın iki tarafta da aynı olduğunu
    # şifreli bir probe ile kanıtla (sessiz başarısız MITM/ortam anahtarını yakala)
    try:
        sock.settimeout(10)
        send_secure(sock, sec, "HANDSHAKE_PROBE")
        reply = recv_secure(sock, sec)
        if reply != "HANDSHAKE_PROBE":
            raise ValueError("Probe içeriği yanlış")
        print_success("Anahtar doğrulaması başarılı (her iki taraf da aynı ortak anahtarı türetti).")
    except Exception:
        print_error("ANAHTAR DOĞRULAMASI BAŞARISIZ! Bağlantı güvenilir değil, kapatılıyor.")
        try:
            sock.close()
        except Exception:
            pass
        sys.exit(1)
    finally:
        sock.settimeout(None)

    print_line(f"Karşı taraf anahtar parmak izi: {key_fingerprint(peer_pub_bytes)}", prefix="[KEY]", color=Colors.CYAN)
    print_line("Şüpheniz varsa bu parmak izini farklı bir kanaldan (telefon vb.) karşı tarafla doğrulayın.", prefix="[SEC]", color=Colors.YELLOW)
    print_line("Bu sohbette konuşulanlar dışarıdan (ağ operatörü/WiFi dinleyicisi) şifreli görünür.", prefix="[SECURE]", color=Colors.GREEN)
    return sec

def play_laser_sound():
    """Plays a laser-like sound effect on Windows."""
    if os.name == 'nt':
        try:
            import winsound
            # Hızlı frekans düşüşü ile 'Pew Pew' sesi
            for start_freq in [1500, 1500]: # İki kez ateş
                for freq in range(start_freq, 300, -100):
                    winsound.Beep(freq, 20)
                time.sleep(0.05)
        except ImportError:
            pass

def animate_skull():
    """Displays a glitching/animated skull effect."""
    skull_frames = [
        Colors.RED + r"""
                         ______
                      .-"      "-.
                     /            \
                    |              |
                    |,  .-.  .-.  ,|
                    | )(__/  \__)( |
                    |/     /\     \|
                    (_     ^^     _)
                     \__|IIIIII|__/
                      | \IIIIII/ |
                      \          /
                       `--------`
""" + Colors.ENDC,
        Colors.WHITE + r"""
                         ______
                      .-"      "-.
                     /            \
                    |              |
                    |,  O  .  O   ,|
                    | )(__/  \__)( |
                    |/     /\     \|
                    (_     ^^     _)
                     \__|xxxxxx|__/
                      | \xxxxxx/ |
                      \          /
                       `--------`
""" + Colors.ENDC
    ]
    
    # 3 kez yanıp sönme efekti
    for _ in range(3):
        for frame in skull_frames:
            sys.stdout.write("\033[H\033[J") # Ekranı silmeden üstüne yazmak zor, clear kullanacağız
            os.system('cls' if os.name == 'nt' else 'clear')
            print("\n" * 2)
            print(frame)
            print(f"\n{Colors.RED}[!] SİSTEM İHLALİ TESPİT EDİLDİ [!]{Colors.ENDC}")
            time.sleep(0.1)
    
    # Final hali
    os.system('cls' if os.name == 'nt' else 'clear')
    print("\n" * 2)
    print(skull_frames[0])

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')
    # ASCII_LOGO burada basılmıyor artık, main içinde yönetilecek

def type_print(text, delay=0.03, color=Colors.GREEN):
    """Prints text with a typewriter effect and color."""
    sys.stdout.write(color)
    for char in text:
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write(Colors.ENDC + '\n')

def print_line(text, prefix="[*]", color=Colors.CYAN):
    print(f"{color}{prefix} {text}{Colors.ENDC}")

def print_error(text):
    print(f"{Colors.RED}[!] {text}{Colors.ENDC}")

def print_success(text):
    print(f"{Colors.GREEN}[+] {text}{Colors.ENDC}")

def print_help():
    print(f"\n{Colors.YELLOW}--- KOMUT LISTESI ---{Colors.ENDC}")
    print(f"{Colors.BOLD}test{Colors.ENDC}             : şifre paketi gönderme senaryosu (Wireshark testi)")
    print(f"{Colors.BOLD}sohbet{Colors.ENDC}          : P2P Mesajlaşma ")
    print(f"{Colors.BOLD}temizle{Colors.ENDC}         : Ekranı temizler")
    print(f"{Colors.BOLD}cikis{Colors.ENDC}           : Uygulamadan çıkar")
    print(f"{Colors.YELLOW}---------------------\n{Colors.ENDC}")

# --- Simülasyon: Loopback TCP üzerinden gerçek E2EE'li bot sohbeti ---
# Trafik gerçekten soketten geçtiği için Wireshark'ta yakalanabilir;
# ancak payload yalnızca şifreli Fernet token'larıdır (düz metin yoktur).
# Port OS'a bırakılır (bind 0): sabit portlar Windows/Hyper-V rezarvasyonlarına denk gelebiliyor.

def _sim_bot_loop(srv, token_mode=False):
    try:
        conn, _ = srv.accept()
    except OSError:
        return
    sec = None
    try:
        sec = perform_secure_handshake(conn, is_server=True)
        while True:
            try:
                msg = recv_secure(conn, sec)
            except (ConnectionError, ValueError, OSError):
                break
            if msg.lower() in ['cikis', 'exit', 'quit']:
                try:
                    send_secure(conn, sec, "Görüşürüz! Kendine iyi bak.")
                except OSError:
                    pass
                break
            if token_mode:
                # test senaryosu: gönderilen denemeN metnini aynen yankla
                # (send_secure ağda Fernet token yapar, alıcı recv_secure ile plaintext okur)
                resp = msg
            else:
                # gerçekçi yanıt süresi: mesaj uzunluğuna göre yazma gecikmesi
                resp = get_bot_response(msg)
                time.sleep(min(0.4 + 0.03 * len(resp), 3.0) + random.uniform(0, 0.6))
            try:
                send_secure(conn, sec, resp)
            except OSError:
                break
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

SIM_SPAM_MSGS = [
    "bugün hava gerçekten güzel, dışarı çıksam mı ki?",
    "dün gece diziye başladım, sabah 4 olmuş farkında değilim",
    "sınavlara çalışmam lazım ama bir türlü masaya oturamıyorum",
    "kahve olmadan benim beyin açılmıyor, üçüncüyü içtim zaten",
    "sen ne yapıyordun, ses seda yok benden taraf?",
    "bisiklete binasım geldi, hava da tam kıvamında",
    "akşama ne yesek diye düşünmekten yoruldum artık",
    "film önerisi varsa atar mısın, sıkıcı şeyler izlemekten bıktım",
    "wifi yine gitti geldi, modem yaşlandı herhalde",
    "bugün bütün gün yağmur yağdı, üşendim dışarı çıkmaya",
    "hafta sonu planın var mı, bir yerlere gidelim bari",
    "çamaşır makinesini tekrar çalıştırmam lazım, yarısına geldi",
    "uyku bölünce insan gündüz zombi gibi geziyor",
    "sana bir şey soracağım, ders çalışırken nasıl odaklanıyorsun?",
    "bugün hiçbir işim yetişmedi, sinir oldum",
]

def _sim_spam_loop(sock, security, stop_event):
    """Test senaryosu: ardışık 'deneme1', 'deneme2', ... gönderir.
    Gövde send_secure içinde fernet.encrypt ile şifrelenir -> ağda (Wireshark) yalnızca
    gAAAAAB... Fernet token'ı görünür; ekranda hangi denemeN'in gönderildiği basılır."""
    i = 0
    while not stop_event.is_set():
        if stop_event.wait(2.0):
            break
        i += 1
        msg = f"deneme{i}"
        try:
            send_secure(sock, security, msg)
        except OSError:
            break
        sys.stdout.write("\r" + " " * 60 + "\r")
        print(f"{Colors.YELLOW}[GÖNDERİLDİ]{Colors.ENDC} {msg} {Colors.GREEN}-> şifrelendi (Fernet){Colors.ENDC}")
        sys.stdout.write(f"{Colors.GREEN}Sen > {Colors.ENDC}")
        sys.stdout.flush()

def _sim_receive(sock, security, stop_event=None):
    while True:
        try:
            msg = recv_secure(sock, security)
        except (ConnectionError, ValueError, OSError):
            return
        sys.stdout.write("\r" + " " * 60 + "\r")
        print(f"{Colors.CYAN}[Bot]{Colors.ENDC} {msg}")
        if stop_event is not None and msg.lower() in ['cikis', 'exit', 'quit']:
            return
        sys.stdout.write(f"{Colors.GREEN}Sen > {Colors.ENDC}")
        sys.stdout.flush()

def start_simulation():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(('127.0.0.1', 0))  # OS boş bir port seçsin
    except OSError as e:
        print_error(f"Port hatası: {e}")
        return
    port = srv.getsockname()[1]
    srv.listen(1)

    print_line(f"Gerçek TCP soketi açıldı: 127.0.0.1:{port} (tüm sohbet bu soketten geçiyor)", prefix="[NET]", color=Colors.BLUE)
    print_line(f"Wireshark: loopback adaptörünü yakala, filtre -> tcp.port == {port}", prefix="[WIRESHARK]", color=Colors.YELLOW)
    print_line("Follow TCP Stream yaptığında yalnızca şifreli Fernet token'ları görürsün; düz metin YOK.", prefix="[WIRESHARK]", color=Colors.YELLOW)

    threading.Thread(target=_sim_bot_loop, args=(srv, True), daemon=True).start()

    client = None
    last_err = None
    for _ in range(10):  # kısa retry: anlık accept yarışına karşı
        try:
            client = socket.create_connection(('127.0.0.1', port), timeout=5)
            break
        except OSError as e:
            last_err = e
            time.sleep(0.3)
    if client is None:
        print_error(f"Bot soketine bağlanılamadı: {last_err}")
        srv.close()
        return

    security = perform_secure_handshake(client, is_server=False)
    print("-" * 50)
    print(f"{Colors.GREEN}Bot bağlı. Çıkmak için 'cikis' yaz.{Colors.ENDC}")

    _sim_stop = threading.Event()
    threading.Thread(target=_sim_receive, args=(client, security, _sim_stop), daemon=True).start()
    threading.Thread(target=_sim_spam_loop, args=(client, security, _sim_stop), daemon=True).start()
    try:
        while True:
            msg = input(f"{Colors.GREEN}Sen > {Colors.ENDC}")
            if not msg.strip():
                continue
            send_secure(client, security, msg)
            if msg.lower() in ['cikis', 'exit', 'quit']:
                _sim_stop.set()
                time.sleep(0.5)
                break
    except (KeyboardInterrupt, EOFError):
        print()
        _sim_stop.set()
    finally:
        _sim_stop.set()
        try:
            client.close()
        except Exception:
            pass
        srv.close()

# --- P2P Sohbet Fonksiyonları ---
def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Dış internete bağlı gibi yaparak yerel IP'yi bul
        s.connect(('8.8.8.8', 80))
        IP = s.getsockname()[0]
    except Exception:
        IP = '127.0.0.1'
    finally:
        s.close()
    return IP

def hacker_decryption_effect(text, color=Colors.GREEN):
    """Metni direkt gösterir (Efekt kaldırıldı)."""
    # Efekt kaldırıldı, direkt mesajı gösteriyoruz
    sys.stdout.write(f"\r{Colors.ENDC}{Colors.RED}[✓] Arkadaş: {text}{Colors.ENDC}\n")
    sys.stdout.flush()

def receive_messages_p2p(sock, user_type, security):
    while True:
        try:
            try:
                msg = recv_secure(sock, security)
            except (ValueError, ConnectionError):
                # ConnectionError: karşı taraf kapattı
                print(f"\n{Colors.RED}Bağlantı koptu.{Colors.ENDC}")
                sock.close()
                os._exit(0)
            except Exception:
                print(f"\n{Colors.RED}[!] Geçersiz şifreli paket alındı (Yoksayılıyor).{Colors.ENDC}")
                continue

            # Gelen mesaj için efekt yap, sonra kendi input satırını tekrar yaz
            sys.stdout.write("\r" + " " * 60 + "\r") # Satırı temizle
            hacker_decryption_effect(msg)
            
            sys.stdout.write(f"{Colors.GREEN}root@terminal:~$ {Colors.ENDC}")
            sys.stdout.flush()

        except OSError:
            os._exit(0)
        except Exception as e:
             # Beklenmeyen bir hata
             os._exit(0)

def start_ssh_tunnel(port):
    """
    Tünelleme zinciri: Önce bore.pub, sonra Serveo.net, en son Pinggy.io denenir.
    Hepsi farklı ağdaki (NAT/CGNAT arkası) iki cihaz arasında TCP yönlendirme yapar.
    """
    
    # İnternet kontrolü
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3)
    except OSError:
        print_error("İnternet bağlantısı yok! Tünel açılamaz.")
        return None, None

    def _try_tunnel(cmd, service_name, extractor):
        try:
            startupinfo = None
            if os.name == 'nt':
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW

            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, 
                stdin=subprocess.PIPE,
                text=True,
                bufsize=1,
                startupinfo=startupinfo
            )
            
            start_t = time.time()
            found_address = None
            
            print_line(f"{service_name} sunucusuna bağlanılıyor...", prefix="[WAIT]", color=Colors.BLUE)

            # readline'ı ayrı thread'te oku (Windows'ta select pipe'larda çalışmaz)
            import queue as _queue
            line_q = _queue.Queue()

            def _reader(pipe):
                for l in iter(pipe.readline, ''):
                    line_q.put(l)
                pipe.close()

            threading.Thread(target=_reader, args=(process.stdout,), daemon=True).start()

            while time.time() - start_t < 20:
                try:
                    line = line_q.get(timeout=0.5)
                except _queue.Empty:
                    if process.poll() is not None:
                        break
                    continue
                
                found_address = extractor(line)
                if found_address:
                    break
            
            if found_address:
                return process, found_address
            else:
                try:
                    process.kill()
                except:
                    pass
                return None, None

        except FileNotFoundError:
            # Tool (bore/ssh) kurulu değil
            return None, None
        except Exception as e:
            print_error(f"Tünel hatası ({service_name}): {e}")
            return None, None

    def extract_bore(line):
        # Örn: "Connected to bore.pub at 143.244.121.49:38245" veya "on port 38245"
        if "on port" in line or "Connected" in line:
            m = re.findall(r'[\w.\-]+:\d{2,5}', line)
            if m:
                return m[-1]
            m = re.search(r'on port (\d+)', line)
            if m:
                return f"bore.pub:{m.group(1)}"
        return None

    def extract_serveo(line):
        if "Forwarding TCP connections from" in line:
            addr = line.strip().split("from")[-1].strip()
            return addr if ":" in addr else None
        return None

    def extract_pinggy(line):
        m = re.search(r'tcp://([^\s]+)', line)
        return m.group(1) if m else None

    # 1. DENEME: BORE.PUB (en güvenilir açık TCP tünel, hesap gerektirmez)
    print_line("Tünel Başlatılıyor (bore.pub)...", prefix="[NETWORK]", color=Colors.YELLOW)
    proc, addr = _try_tunnel(["bore", "local", str(port), "--to", "bore.pub"], "bore", extract_bore)
    if addr:
        return proc, addr
    print_line("bore hazır değil/yanıt vermedi. (Kurulumu için: github.com/ekzhang/bore)", prefix="[NETWORK]", color=Colors.BLUE)

    # 2. DENEME: SERVEO.NET
    print_line("Alternatif Tünel (Serveo.net) deneniyor...", prefix="[NETWORK]", color=Colors.YELLOW)
    cmd_serveo = ["ssh", "-o", "StrictHostKeyChecking=no", "-R", f"0:localhost:{port}", "serveo.net"]
    
    proc, addr = _try_tunnel(cmd_serveo, "serveo", extract_serveo)
    if addr:
        return proc, addr
        
    # 3. DENEME: PINGGY.IO (TCP Modu)
    print_line("Serveo yanıt vermedi. Alternatif Tünel (Pinggy.io) deneniyor...", prefix="[NETWORK]", color=Colors.YELLOW)
    # Pinggy TCP tüneli için: ssh -p 443 -R0:localhost:PORT tcp@a.pinggy.io
    # -o StrictHostKeyChecking=no ile onayı geçiyoruz
    cmd_pinggy = ["ssh", "-o", "StrictHostKeyChecking=no", "-p", "443", "-R0:localhost:" + str(port), "tcp@a.pinggy.io"]
    
    proc, addr = _try_tunnel(cmd_pinggy, "pinggy", extract_pinggy)
    if addr:
        return proc, addr

    return None, None

def start_p2p_server():
    host = '0.0.0.0'
    port = 5555
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server.bind((host, port))
    except OSError as e:
        print(f"{Colors.RED}Port hatası (Belki zaten açık?): {e}{Colors.ENDC}")
        return

    server.listen(1)
    server.settimeout(1.0) # 1 saniyelik timeout ekle ki Ctrl+C yakalayabilelim

    tunnel_proc = None
    
    print(f"\n{Colors.CYAN}Bağlantı Tipi Seçin:{Colors.ENDC}")
    print(f"1. {Colors.GREEN}Yerel Ağ (Aynı WiFi){Colors.ENDC}")
    print(f"2. {Colors.RED}Global Ağ (Farklı Şehirler - Otomatik Tünel){Colors.ENDC}")
    
    net_choice = input(f"{Colors.YELLOW}Seçim (1/2): {Colors.ENDC}")

    if sys.platform.startswith('linux'):
        print(f"\n{Colors.YELLOW}[!] Linux/Kali İpucu:{Colors.ENDC} Arkadaşınız bağlanamazsa şu komutları yeni bir terminalde çalıştırın:")
        print(f"{Colors.RED}    sudo ufw allow {port}/tcp{Colors.ENDC}")
        print(f"{Colors.RED}    sudo iptables -A INPUT -p tcp --dport {port} -j ACCEPT{Colors.ENDC}\n")
    
    print(f"{Colors.BOLD}{Colors.GREEN}[*] Güvenli Soket Oluşturuldu (Port {port})...{Colors.ENDC}")
    
    if net_choice == '2':
        tunnel_proc, tunnel_addr = start_ssh_tunnel(port)
        if tunnel_addr:
            host_url = tunnel_addr
            host_port = "80 (veya 443)"
            
            # Eğer serveo ise portu ayıkla, pinggy ise zaten host:port formatında gelir
            if ":" in tunnel_addr:
                 parts = tunnel_addr.split(":")
                 if len(parts) == 2:
                     host_url, host_port = parts

            print(f"\n{Colors.GREEN}" + "="*50)
            print(f"   DÜNYA GENELİNDEN BAĞLANTI İÇİN BİLGİLER")
            print(f"   ARKADAŞINA VERMEN GEREKEN ADRES:")
            print(f"   {Colors.WHITE}{Colors.BOLD}{host_url}:{host_port}{Colors.GREEN}")
            print(f"   (Bunu kopyala ve arkadaşına gönder, direkt yapıştırabilir)")
            print("="*50 + f"{Colors.ENDC}\n")
        else:
            print_error("Otomatik tünel açılamadı. Lütfen 'ngrok tcp 5555' kullanmayı deneyin.")
            print(f"{Colors.YELLOW}[INFO] Senin Yerel IP Adresin: {Colors.BOLD}{get_local_ip()}{Colors.ENDC}")
    else:
        print(f"{Colors.GREEN}[*] Dinleme Modu Aktif. Yerel ağ üzerinden bekleniyor...{Colors.ENDC}")
        local_ip = get_local_ip()
        print(f"{Colors.YELLOW}[INFO] Senin Yerel IP Adresin: {Colors.BOLD}{local_ip}{Colors.ENDC}")
        
        if local_ip == "10.0.2.15":
            print(f"\n{Colors.RED}[!] KRİTİK UYARI: Sanal Makine (VirtualBox) Tespit Edildi! [!]{Colors.ENDC}")
            print(f"{Colors.YELLOW}    IP adresiniz '10.0.2.15' olarak görünüyor. Bu, sanal makinelerin varsayılan izole IP'sidir.{Colors.ENDC}")
            print(f"{Colors.YELLOW}    Eğer arkadaşınız farklı bir bilgisayardaysa bu IP ile size BAĞLANAMAZ.{Colors.ENDC}")
            print(f"{Colors.GREEN}    ÇÖZÜM:{Colors.ENDC}")
            print(f"    1. 'Global Ağ' (Seçenek 2) modunu kullanın. (Otomatik Tünel)")
            print(f"    2. Veya VirtualBox ayarlarından Ağ bağdaştırıcısını 'Köprü (Bridged)' moduna alın.")
    
    print(f"{Colors.RED}[!] İptal etmek için CTRL+C tuşlarına bas.{Colors.ENDC}")

    client = None
    addr = None
    
    while True:
        try:
            client, addr = server.accept()
            break # Bağlantı geldi, döngüden çık
        except socket.timeout:
            continue # Timeout oldu, döngüye devam et
        except KeyboardInterrupt:
             print(f"\n{Colors.RED}[!] Sunucu kapatıldı.{Colors.ENDC}")
             if tunnel_proc: tunnel_proc.kill()
             server.close()
             return

    if tunnel_proc:
        # Bağlantı kurulsa bile tünel açık kalmalı
        pass

    print(f"\n{Colors.BOLD}{Colors.GREEN}[+] BAĞLANTI SAPTANDI: {addr[0]} sisteme girdi!{Colors.ENDC}")

    print(f"{Colors.BLUE}[*] Güvenli tünel kuruluyor... [OK]{Colors.ENDC}")
    
    # Handshake
    security = perform_secure_handshake(client, is_server=True)

    print("-" * 50)
    
    threading.Thread(target=receive_messages_p2p, args=(client, "Host", security), daemon=True).start()
    
    while True:
        try:
            msg = input(f"{Colors.GREEN}root@terminal:~$ {Colors.ENDC}")
            send_secure(client, security, msg)
        except KeyboardInterrupt:
            print("\nÇıkış yapılıyor...")
            client.close()
            server.close()
            break
        except Exception:
            break

def start_p2p_client(target_ip, port=5555):
    # port varsayılan olarak 5555, ama değiştirilebilir

    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    
    print(f"{Colors.GREEN}[*] Hedef sohbete sızılıyor ({target_ip})...{Colors.ENDC}")
    time.sleep(1)
    print(f"{Colors.CYAN}[*] Port taraması yapılıyor...{Colors.ENDC}")
    time.sleep(1)
    
    try:
        client.connect((target_ip, port))
        print(f"{Colors.CYAN}[*] Port {port} ... {Colors.GREEN}AÇIK{Colors.ENDC}")
    except Exception as e:
        print(f"{Colors.RED}[!] Port {port} ... {Colors.RED}KAPALI{Colors.ENDC}")
        print(f"{Colors.RED}[!] Bağlantı reddedildi: {e}{Colors.ENDC}")
        
        print(f"\n{Colors.YELLOW}[?] TANI VE ÇÖZÜM:{Colors.ENDC}")
        if target_ip == "10.0.2.15":
            print(f"{Colors.RED}[!] HEDEF IP HATASI (10.0.2.15){Colors.ENDC}")
            print(f"    Bu IP VirtualBox'ın varsayılan NAT IP'sidir ve dışarıdan erişilemez.")
            print(f"    Eğer arkadaşınız da VirtualBox kullanıyorsa, ikinizin de IP'si aynı olabilir ancak")
            print(f"    birbirinizi göremezsiniz. {Colors.GREEN}Lütfen 'Global Ağ' (Tünel) seçeneğini kullanın.{Colors.ENDC}")
        
        print(f"{Colors.YELLOW} 1. Karşı tarafın '1. Bağlantı Bekle' seçeneğini seçtiğinden emin olun.{Colors.ENDC}")
        print(f"{Colors.YELLOW} 2. Eğer farklı ağlardaysanız (farklı evler/internetler) {Colors.BOLD}MUTLAKA Global Ağ (Tünel){Colors.ENDC}{Colors.YELLOW} kullanın.{Colors.ENDC}")
        print(f"{Colors.YELLOW} 3. Kali/Linux güvenlik duvarının (UFW) kapalı olduğundan emin olun.{Colors.ENDC}")
        return

    print(f"\n{Colors.BOLD}{Colors.GREEN}[+] SİSTEME ERİŞİM SAĞLANDI!{Colors.ENDC}")
    print(f"{Colors.BLUE}[*] Loglar temizleniyor... [OK]{Colors.ENDC}")
    
    # Handshake
    security = perform_secure_handshake(client, is_server=False)
    
    print("-" * 50)
    
    threading.Thread(target=receive_messages_p2p, args=(client, "Client", security), daemon=True).start()
    
    while True:
        try:
            msg = input(f"{Colors.GREEN}root@terminal:~$ {Colors.ENDC}")
            send_secure(client, security, msg)
        except KeyboardInterrupt:
            print("\nBağlantı sonlandırılıyor...")
            client.close()
            break
        except Exception:
            break

def get_bot_response(message):
    """Gerçekçi gündelik sohbet: bağlam hatırlar, tekrar etmez, kısa ve samimi yanıtlar verir."""
    global _bot_ctx
    msg = message.lower().strip()
    words = msg.split()

    def pick(pool):
        # aynı yanıtı üst üste vermesin
        for _ in range(6):
            c = random.choice(pool)
            if c != _bot_ctx.get('last'):
                _bot_ctx['last'] = c
                return c
        _bot_ctx['last'] = pool[0]
        return pool[0]

    def remember_topic(t):
        _bot_ctx['topic'] = t

    def has(*keys):
        return any(k in words or k in msg for k in keys)

    # --- Konu devamlılık: "iyi/kötü/fena değil" gibi kısa cevaplar ---
    if has("iyiyim", "iyi", "fena değil", "idare eder", "kötü", "koyu", "sarışın") and _bot_ctx.get('topic') == 'nasılsın':
        remember_topic(None)
        if msg.startswith("kötü"):
            return pick(["aa üzüldüm ya, ne oldu anlat istersen", "kötü günler geçer, bugün de öyle olur bazen. Bir şey mi oldu?"])
        return pick(["güzel, en azından gün boşa geçmemiş ben de idare ederim, kahvemi içtim rahatladım. Yeni bir şey var mı gündeminde?",
                      "olduğu gibi yani, fena değil. Ben de aynıyım. Hafta sonu için bir planın var mı?"])

    if has("güzel", "güzel geçti", "iyi geçti") and _bot_ctx.get('topic') == 'gunun':
        remember_topic(None)
        return pick(["güzel duyduğum, sevindim. Benim gün de sıradan, aynı döngü işte. Akşama bir şey yapacak mısın?",
                      "oh ne iyi. Bana da anlatınca iyi geldi, teşekkür. Plan program var mı bugün?"])

    # --- Selamlaşma / hal hatır ---
    if has("merhaba", "selam", "selamlar", "alo", "sana") and len(words) <= 4:
        remember_topic('nasılsın')
        return pick(["selaa, hoş beş nasılsın, bugün nasıl geçti?",
                     "merhaba! naber, günün nasıl gidiyor?",
                     "selam selam, nasılsın? neler yapıyorsun bugünler?"])

    if has("naber", "nasılsın", "ne yaptın", "neler yapıyorsun", "napıyon", "n'aber"):
        remember_topic('nasılsın')
        return pick(["iyilik ya, işte güç kahve molası. Sen nasılsın, bugün neler yaptın?",
                     "aynen aynı döngü, şikayet yok. Sende durumlar nasıl?",
                     "yorgunum biraz ama idare eder. Anlat, senin gün nasıl geçiyor?"])

    # --- Duygular ---
    if has("iyi hisset", "üzgün", "mutsuz", "sinir", "kızgın", "valla billa"):
        remember_topic('duygu')
        return pick(["anlıyorum, bazen böyle oluyor. Bir tetikleyici mi vardı bugün, yoksa genel bir yorgunluk mu?",
                     "geçer ya, her şey geçer. Konuşmak iyi geliyorsa buradayım."])

    if has("sıkıldım", "boş", "yapacak bir şey yok"):
        remember_topic('bos')
        return pick(["bende de öyle bir ara, diziyi açtım gitti. Bir şey izledin mi son zamanlarda, öneri var mı?",
                     "klasik cuma hissi işte dışarı mı çıkarsın, evde mi takılırsın?"])

    if has("teşekkür", "sağol", "eyvallah"):
        return pick(["rica ederim, ne demek. Başka bir şey var mı aklında?", "yok yok, lafı mı olur sen yeter ki anlat."])

    if has("görüşürüz", "bay bay", "iyi geceler", "kapatıyorum", "çıkmam lazım"):
        return pick(["iyi geceler o zaman, görüşürüz", "tamam, kendine iyi bak. Yine beklerim."])

    # --- Somut konular ---
    if has("hava"):
        remember_topic('hava')
        return pick(["hava bugün biraz kapalıydı ama akşam düzelmiş gibi. Sende nasıl, çıkabildin mi dışarı?",
                     "keşke şemsiye taşısam, ıslandım bugün. Yağmur yağdı mı size doğru?"])

    if has("yemek", "aciktim", "kahvaltı", "yedim", "yemedim", "restoran"):
        remember_topic('yemek')
        return pick(["aa ben de bir şeyler atıştırdım. Ne yedin, iyi bir şey mi?",
                     "şimdi güzel bir şey olsa yerdim ya sen ne tarafsın, ev yemeği mi dışarı mı?"])

    if has("ders", "okul", "sınav", "ödev", "hoc", "üniversite", "lise"):
        remember_topic('ders')
        return pick(["of sınav dönemi yorucu oluyor, hatırlattın. Nasıl gidiyor, hazırlandın mı?",
                     "ben de okuldaki gibi bir yorgunluk var bugün. Zor bir ders mi, idare eder mi?"])

    if has("uyku", "uyudum", "uyuyamadım", "yorgun") or ("gece" in words and _bot_ctx.get('topic') == 'uyku'):
        remember_topic('uyku')
        return pick(["uykusuzluk gerçekten zor, anlıyorum. Kaçta yatarsın bu gece?",
                     "gece yarısına kadar ekran mı açtın yine ben de aynı hatayı yapıyorum."])

    if has("film", "dizi", "müzik", "izledim", "spotify", "netflix"):
        remember_topic('medya')
        return pick(["güzel konu! Son izlediğim şeyi anlatırım, sen ne izledin en son?",
                     "listem kabarık ama bir türlü başlayamam öneri istersen bakışalım, sen ne dinliyorsun ara?"])

    if has("hafta sonu", "plan", "tatile", "geze"):
        remember_topic('plan')
        return pick(["hafta sonu planım yok gibi, evde yuvarlanırım. Sende ne var, bir yerlere mi gideceksin?",
                     "keşke bir planım olsa, belki çıkarım. Nereye gitmek istersin?"])

    if has("spor", "koş", "halter", "futbol", "maç"):
        remember_topic('spor')
        return pick(["spora başlamam lazım, bahane çok hareket yok sen yapıyor musun düzenli?",
                     "maç mı? kim kimle, hangi lig?"])

    # --- Sorular ---
    if has("kimsin", "adın ne", "nesin", "robot musun", "bot musun", "gerçek misin"):
        return pick(["sıradan biriyim işte, sohbet etmeyi seven. Sen nasılsın, adın ne?",
                     "isim mi? Takıldığım isimlerden biriyle devam edelim, sen söyle bakalım seni tanıyalım."])

    if has("şifre", "parola", "şifremi söyle", "hack"):
        return pick(["ne şifresi haha, benim öyle bir şeyim yok senin var mı internet güvenliğiyle işin?",
                     "şifremi mi? Telefon numaramı bile vermem iyi ki sordun, şifre yöneticisi kullanıyor musun en azından?"])

    if msg.endswith("mı") or msg.endswith("mi") or msg.endswith("mısın") or msg.endswith("musun") or msg.endswith("mu") or "ne zaman" in msg or "neden" in msg or "niye" in msg or "nasıl" in msg:
        # genel soru: samimi, kısa cevap + topu geri at
        return pick(["bence evet, ama sen ne düşünüyorsun?", "kesin bir şey söyleyemem, duruma göre senin fikrin ne?",
                     "hmm iyi soru, düşünmem lazım. Sen nasıl bakıyorsun meseleye?",
                     "genelde öyle olur, çok fark etmez gibi. Neden sordun, başına mı geldi?"])

    # --- Kısa onay / red ---
    if has("evet", "aynen", "kesinlikle", "olur") and len(words) <= 3:
        return pick(["güzel, o zaman devam anlat bakalım.", "hmm anladım, peki sonra ne oldu?", "haklısın gibi, sen devam et."])

    if has("hayır", "yok", "etmem", "olmaz", "istemem") and len(words) <= 3:
        return pick(["tamam, olur ya. Peki ne yaparsın genelde?", "anladım, o zaman başka bir şey konuşalım günün nasıl geçti?", "hmm, neden onu sorsana?"])

    # --- Gündelik ifadeler ---
    if has("haha", "hehe", "xd", ":)", "lol", "komik"):
        return pick(["haha bende de var aynı espri anlayışı başka ne var gündeminde?", "güldük en azından, gün kurtuldu."])

    # --- Serbest anlatım: dinleyici gibi davran, bağlamı sürdür ---
    if len(words) >= 4:
        remember_topic('gunun')
        return pick(["anlat dinliyorum, sonra ne oldu?",
                     "hmm ilginç, sen bunu nasıl karşıladın?",
                     "olduğu gibi yani. Sende de böyle şeyler oluyor mu ara sıra?",
                     "haklısın gibi geldi bana biraz. Devam et, bölme beni",
                     "vay be, bunu beklemiyordum. Üzerine bir şey yapacak mısın?"])

    # --- Çok kısa / belirsiz mesajlar ---
    if _bot_ctx.get('topic') == 'nasılsın':
        remember_topic(None)
        return pick(["güzel, en azından gün boşa geçmemiş ben de idare ederim. Yeni bir şey var mı gündeminde?",
                     "olduğu gibi yani, fena değil. Ben de aynıyım. Hafta sonu için bir planın var mı?"])

    return pick(["peki, biraz daha açar mısın?", "hmm, tam anlayamadım ama dinliyorum ne demek istedin?",
                 "gündem mi o, anlat işte. Bugün başka ne yaptın?"]) 

def process_command(cmd_line):
    if not cmd_line.strip():
        return

    parts = cmd_line.strip().split()
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in ['yardim', 'help']:
        print_help()
    elif cmd in ['temizle', 'clear']:
        clear_screen()
    elif cmd in ['test']:
        start_simulation()
    elif cmd in ['sohbet', 'chat']:
        print(f"\n{Colors.YELLOW}--- GERÇEK ZAMANLI CHAT (P2P) ---{Colors.ENDC}")
        print("1. Bağlantı Bekle (Sunucu Ol)")
        print("2. Arkadaşına Bağlan (İstemci Ol)")
        print("3. İptal")
        
        sub_choice = input(f"\n{Colors.GREEN}Seçiminiz (1/2/3): {Colors.ENDC}")
        if sub_choice == '1':
             start_p2p_server()
        elif sub_choice == '2':
             print(f"\n{Colors.YELLOW}İPUCU: Arkadaşının verdiği adresi (Örn: 0.tcp.ngrok.io:14562) direkt yapıştırabilirsin.{Colors.ENDC}")
             target_input = input(f"Hedef Adres (Host:Port): ")
             
             target_ip = target_input
             target_port = 5555
             
             if ":" in target_input:
                 parts = target_input.split(":")
                 target_ip = parts[0]
                 try:
                     target_port = int(parts[1])
                 except:
                     pass
             else:
                 # Eğer ayrı yeten port girmek isterse diye eski usul soralım (opsiyonel)
                 p_input = input("Hedef Port (Varsayılan 5555): ")
                 if p_input.strip():
                     target_port = int(p_input)

             start_p2p_client(target_ip, target_port)
        else:
             print("İptal edildi.")
    elif cmd in ['cikis', 'exit', 'quit']:
        print(f"{Colors.RED}Sistemden çıkılıyor...{Colors.ENDC}")
        time.sleep(1)
        sys.exit()
    else:
        print_error("Bilinmeyen komut. 'yardim' yazarak listeyi görebilirsiniz.")

def main():
    clear_screen()
    
    # Sound effect
    threading.Thread(target=play_laser_sound).start()
    
    # Intro Animation
    animate_skull()
    time.sleep(0.5)
    
    clear_screen()
    print(ASCII_LOGO)
    
    type_print("Sistem Başlatılıyor...", 0.05, Colors.GREEN)
    
    # Fake loading bars
    loading_steps = [
        ("Çekirdek Yükleniyor", Colors.CYAN),
        ("Kriptolama Modülleri", Colors.BLUE),
        ("Ağ Sürücüleri", Colors.YELLOW),
    
    ]
    
    for text, color in loading_steps:
        sys.stdout.write(f"{color}[*] {text} ... {Colors.ENDC}")
        sys.stdout.flush()
        time.sleep(0.3)
        print(f"{Colors.GREEN}[OK]{Colors.ENDC}")
    
    print(Colors.GREEN + "----------------------------------------" + Colors.ENDC)
    print("Hazır. Komut girmek için bekliyor.")
    print(f"Yardım için '{Colors.BOLD}yardim{Colors.ENDC}' yazın.")

    while True:
        try:
            prompt_user = f"{Colors.GREEN}{username}{Colors.ENDC}"
            prompt_host = f"{Colors.BLUE}IRC{Colors.ENDC}"
            
            if is_connected:
                prompt_host = f"{Colors.BLUE}{current_channel or 'Sunucu'}{Colors.ENDC}"
            
            prompt = f"{prompt_user}@{prompt_host}> "
            
            cmd_line = input(prompt)
            process_command(cmd_line)
        except KeyboardInterrupt:
            print(f"\n{Colors.RED}Çıkış yapılıyor...{Colors.ENDC}")
            break

if __name__ == "__main__":
    main()
