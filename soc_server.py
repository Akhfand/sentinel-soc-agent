from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
import time
from tools_db import cursor, unblock_ip
from agent_brain import analisis_log_keamanan
import os

#konfigurasi keamanan API
API_KEY_RAHASIA = os.environ.get("SOC_API_KEY", "SENTINEL-SOC-2026")
riwayat_request = {}

class SentinelSOCServer(BaseHTTPRequestHandler):
    def end_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def kirim_json(self, status_code, data_dict):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.end_headers()
        self.wfile.write(json.dumps(data_dict).encode("utf-8"))

    def do_GET(self):
        if self.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return

        if self.path == "/api/dashboard":
            cursor.execute("SELECT id, judul, tingkat, rekomendasi FROM triage_logs ORDER BY id DESC")
            daftar_logs = [{"id": r[0], "judul": r[1], "tingkat": r[2], "rekomendasi": r[3]} for r in cursor.fetchall()]
            cursor.execute("SELECT ip, alasan FROM blocked_ips")
            daftar_blokir = [{"ip": r[0], "alasan": r[1]} for r in cursor.fetchall()]
            self.kirim_json(200, {"status": "ok", "logs": daftar_logs, "blocked": daftar_blokir})
            return

        with open("dashboard.html", "rb") as file:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(file.read())

    def do_POST(self):
        if self.path == "/api/analyze":
            ip_klien = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
            cursor.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip_klien,))
            if cursor.fetchone():
                self.kirim_json(403, {"status": "forbidden", "pesan": f"Akses ditolak Firewall: IP {ip_klien} terblokir!"})
                return

            kunci_klien = self.headers.get("X-API-KEY", "")
            if not secrets.compare_digest(kunci_klien, API_KEY_RAHASIA):
                self.kirim_json(401, {"status": "error", "pesan": "API Key tidak valid!"})
                return

            
            sekarang = time.time()
            daftar_waktu = [t for t in riwayat_request.get(ip_klien, []) if sekarang - t < 10]

            if len(daftar_waktu) >= 3:
                self.kirim_json(429, {"status": "error", "pesan": "Terlalu banyak permintaan! Tunggu 10 detik"})
                return

            daftar_waktu.append(sekarang)
            riwayat_request [ip_klien] = daftar_waktu

            try:
                panjang = int(self.headers.get("Content-Length", 0))
                body_mentah = self.rfile.read(panjang).decode("utf-8")
                data = json.loads(body_mentah)
            except (ValueError, json.JSONDecodeError):
                self.kirim_json(400, {"status": "error", "pesan": "Format JSON tidak valid"})
                return

            log_mentah = str(data.get("log_mentah", "")).strip()

            if not log_mentah or len(log_mentah) > 500:
                self.kirim_json(400, {"status": "error", "pesan": "Log tidak valid (1-500 karakter)!"})
                return

            kesimpulan = analisis_log_keamanan(log_mentah)
            self.kirim_json(200, {"status": "ok", "kesimpulan": kesimpulan})

        if self.path == "/api/unblock":
            kunci_klien = self.headers.get("X-API-Key", "")
            ip_klien = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
            cursor.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip_klien,))
            if cursor.fetchone():
                self.kirim_json(403, {"status": "forbidden", "pesan": f"Akses ditolak Firewall: IP {ip_klien} terblokir!"})
                return
            if not secrets.compare_digest(kunci_klien, API_KEY_RAHASIA):
                self.kirim_json(401, {"status": "error", "pesan": "API Key tidak valid!"})
                return
            try:
                panjang = int(self.headers.get("Content-Length", 0 ))
                body_mentah = self.rfile.read(panjang).decode("utf-8")
                data = json.loads(body_mentah)
            except (ValueError, json.JSONDecodeError):
                self.kirim_json(400, {"status": "error", "pesan": "Format JSON tidak valid"})
                return
            target_ip = str(data.get("ip", "")).strip()
            hasil_str = unblock_ip(target_ip)
            hasil = json.loads(hasil_str)
            self.kirim_json(200, hasil)
            return
                    


if __name__ == "__main__":
    server = HTTPServer(("localhost", 8080), SentinelSOCServer)
    print("[+] Sentinel-SOC AI Agent Server aktif di http://localhost:8080")
    server.serve_forever()