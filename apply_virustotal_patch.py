from pathlib import Path
import sys

SERVER_FILE = Path(sys.argv[1] if len(sys.argv) > 1 else "server.py")
MARKER = "register_virustotal_routes(app, auth, rate_limit, body, ApiError)"

def main():
    if not SERVER_FILE.is_file():
        raise SystemExit("Khong tim thay server.py. Hay chay script trong thu muc server da giai nen.")

    source = SERVER_FILE.read_text(encoding="utf-8")
    if MARKER in source:
        print("VirusTotal endpoint da duoc dang ky; khong can sua lai.")
        return

    anchor = '\nstart_news_worker()\n\nif __name__ == "__main__":'
    if anchor not in source:
        raise SystemExit("Khong tim thay diem chen an toan trong server.py. Khong co tep nao bi thay doi.")

    backup = SERVER_FILE.with_suffix(".py.before_virustotal.bak")
    if not backup.exists():
        backup.write_text(source, encoding="utf-8")

    registration = (
        "\nfrom virustotal_integration import register_virustotal_routes\n"
        "register_virustotal_routes(app, auth, rate_limit, body, ApiError)\n"
    )
    SERVER_FILE.write_text(source.replace(anchor, registration + anchor, 1), encoding="utf-8")
    print("Da cap nhat server.py; tep goc duoc sao luu thanh " + backup.name)
    print("Hay dat VIRUSTOTAL_API_KEY trong .env tren may chu, khong dua key vao APK/GitHub.")

if __name__ == "__main__":
    main()
