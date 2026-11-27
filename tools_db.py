import sqlite3
import json
import ipaddress

#connecting database
db = sqlite3.connect("sentinel.db", check_same_thread=False)
cursor = db.cursor()

#tingkat bahaya
TINGKAT_VALID = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

#inisialisasi 2 tabel database
cursor.execute("CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, alasan TEXT NOT NULL)")
cursor.execute("CREATE TABLE IF NOT EXISTS triage_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, judul TEXT NOT NULL, tingkat TEXT NOT NULL, rekomendasi TEXT NOT NULL)")
db.commit()

#cek reputasi IP
def cek_status_ip(ip_address):
    ip_bersih = str(ip_address).strip()
    try:
        ipaddress.ip_address(ip_bersih)
    except ValueError:
        return json.dumps({"status": "error", "pesan": "Format IP tidak valid"})

    cursor.execute("SELECT alasan FROM blocked_ips WHERE ip = ?", (ip_bersih,))
    hasil = cursor.fetchone()
    if hasil:
        return json.dumps({"ip": ip_bersih, "diblokir": True, "alasan": hasil[0]})
    return json.dumps({"ip": ip_bersih, "diblokir": False, "alasan": "Belum ada catatan pelanggaran"})

#blokir IP
def blokir_ip(ip_address, alasan):
    ip_bersih = str(ip_address).strip()
    alasan_bersih = str(alasan).strip()
    try:
        ipaddress.ip_address(ip_bersih)
    except ValueError:
        return json.dumps({"status": "error", "pesan": "IP tidak valid!"})
    if not alasan_bersih or len(alasan_bersih) > 50:
        return json.dumps({"status": "error", "pesan": "Alasan tidak valid!"})

    cursor.execute("INSERT OR IGNORE INTO blocked_ips (ip, alasan) VALUES (?, ?)", (ip_bersih, alasan_bersih))
    db.commit()
    return json.dumps({"status": "blocked", "ip": ip_bersih, "pesan": "IP berhasil diblokir!"})

#catat laporan hasil analisis
def simpan_insiden(judul, tingkat, rekomendasi):
    judul_bersih = str(judul).strip()
    tingkat_bersih = str(tingkat).upper().strip()
    rekom_bersih = str(rekomendasi).strip()
    if not judul_bersih or len(judul_bersih) > 100:
        return json.dumps({"status": "error", "pesan": "Judul tidak valid!"})
    if tingkat_bersih not in TINGKAT_VALID:
        return json.dumps({"status": "error", "pesan": "Tingkat bahaya tidak valid!"})
    if not rekom_bersih or len(rekom_bersih) > 300:
        return json.dumps({"status": "error", "pesan": "Rekomendasi tidak valid"})

    cursor.execute("INSERT OR IGNORE INTO triage_logs (judul, tingkat, rekomendasi) VALUES (?, ?, ?)", (judul_bersih, tingkat_bersih, rekom_bersih))
    db.commit()
    return json.dumps({"status": "saved", "pesan": "Laporan triase AI tersimpan!"})

# Validasi IP & hapus dari tabel blocked_ips
def unblock_ip(ip_address):
    ip_bersih = str(ip_address).strip()
    try:
        ipaddress.ip_address(ip_bersih)
    except ValueError:
        return json.dumps({"status": "error", "pesan": "Format IP tidak valid!"})

    cursor.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip_bersih,))
    db.commit
    return json.dumps({"status": "unblocked", "ip": ip_bersih, "pesan": "Blokir IP berhasil dibuka!"})


if __name__ == "__main__":
    print("1. Tes cek IP awal:", cek_status_ip("10.0.0.99"))
    print("2. Tes blokir IP:", blokir_ip("10.0.0.99", "Percobaan SQL Injecton berulang"))
    print("3. Tes cek IP berulang:", cek_status_ip("10.0.0.99"))
    print("4. Tes simpan insiden:", simpan_insiden("Serangan SQLi Login", "CRITICAL", "Blokir IP & audit query"))