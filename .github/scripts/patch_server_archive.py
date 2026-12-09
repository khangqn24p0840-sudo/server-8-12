from __future__ import annotations

import argparse
from pathlib import Path


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"Expected exactly one anchor for {label}; found {count}")
    return text.replace(old, new, 1)


def patch_server(server_path: Path) -> None:
    text = server_path.read_text(encoding="utf-8")
    text = replace_once(text, "from urllib.parse import urlparse\n",
                        "from urllib.parse import urlparse, urlencode\n", "URL imports")
    text = replace_once(
        text,
        'VIETQR_API_KEY = os.environ.get("VIETQR_API_KEY", "").strip()\n',
        'VIETQR_API_KEY = os.environ.get("VIETQR_API_KEY", "").strip()\n'
        'VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()\n',
        "VirusTotal config",
    )
    text = replace_once(
        text,
        "MAX_IMAGE_BYTES = 5 * 1024 * 1024\n",
        "MAX_IMAGE_BYTES = 5 * 1024 * 1024\n"
        "MAX_VIDEO_FRAME_BYTES = 450 * 1024\n"
        "MAX_VIDEO_TOTAL_BYTES = 3 * 1024 * 1024\n"
        "MAX_VIDEO_FRAMES = 12\n",
        "video upload limits",
    )

    media_anchor = (
        "MEDIA_SYSTEM = (\n"
        '    "Bạn hỗ trợ kiểm tra ảnh có dấu hiệu tạo bằng AI/ghép/chỉnh sửa (ảnh chân dung, giấy tờ, chuyển khoản, "\n'
        '    "ảnh video call). Nhìn các dấu hiệu: da/tóc/răng/mắt bất thường, bàn tay, chữ méo, ánh sáng-bóng đổ mâu thuẫn, "\n'
        '    "viền ghép. Đây chỉ là chỉ báo, không phải kết luận. "\n'
        '    \'Chỉ trả về JSON: {"fake_probability": số 0-1, "note": "một câu tiếng Việt nêu dấu hiệu chính"}.\'\n'
        ")\n"
    )
    video_prompt = (
        media_anchor
        + "\nVIDEO_SYSTEM = (\n"
        '    "Bạn phân tích chuỗi ngắn ảnh crop khuôn mặt lấy mẫu từ video call theo thứ tự thời gian. "\n'
        '    "Chỉ xét dấu hiệu qua nhiều khung: biến dạng hình học không nhất quán, viền ghép, kết cấu da thay đổi, "\n'
        '    "ánh sáng không nhất quán và chuyển động mặt thiếu tự nhiên. "\n'
        '    "Ảnh crop thưa không đủ để khẳng định deepfake; không kết luận chỉ vì ảnh nén, mờ hoặc thiếu sáng. "\n'
        '    "Không suy đoán danh tính. Nêu rõ giới hạn mẫu khi bằng chứng yếu. "\n'
        '    \'Chỉ trả về JSON: {"fake_probability": số 0-1, "confidence": "LOW|MEDIUM|HIGH", "note": "một câu tiếng Việt"}.\'\n'
        ")\n"
    )
    text = replace_once(text, media_anchor, video_prompt, "video analysis prompt")

    route_block = r'''\n\n# ----------------------------------------------------------------- quét URL với VirusTotal\ndef validate_public_http_url(raw_url):\n    value = str(raw_url or "").strip()\n    if not value or len(value) > 2048 or re.search(r"\s", value):\n        raise ApiError("Đường link trống, quá dài hoặc chứa khoảng trắng.")\n    try:\n        parsed = urlparse(value)\n        host = (parsed.hostname or "").strip().lower().rstrip(".")\n        _ = parsed.port\n    except ValueError:\n        raise ApiError("Đường link không hợp lệ.")\n    if parsed.scheme.lower() not in ("http", "https") or not host:\n        raise ApiError("Chỉ hỗ trợ đường link HTTP hoặc HTTPS.")\n    if parsed.username or parsed.password:\n        raise ApiError("Không gửi đường link chứa thông tin đăng nhập nhúng.")\n    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".localhost", ".internal", ".test")):\n        raise ApiError("Không gửi địa chỉ mạng nội bộ tới dịch vụ quét bên ngoài.")\n    try:\n        ip = ipaddress.ip_address(host)\n        if not ip.is_global:\n            raise ApiError("Không gửi địa chỉ IP riêng tư hoặc nội bộ tới dịch vụ quét bên ngoài.")\n    except ValueError:\n        try:\n            ascii_host = host.encode("idna").decode("ascii")\n        except UnicodeError:\n            raise ApiError("Tên miền không hợp lệ.")\n        if "." not in ascii_host or len(ascii_host) > 253:\n            raise ApiError("Tên miền không hợp lệ.")\n    return value\n\n\ndef virustotal_json_response(response):\n    raw = response.read(512 * 1024 + 1)\n    if len(raw) > 512 * 1024:\n        raise ApiError("Phản hồi VirusTotal vượt giới hạn.", 502)\n    try:\n        payload = json.loads(raw.decode("utf-8"))\n    except (UnicodeDecodeError, ValueError):\n        raise ApiError("Phản hồi VirusTotal không hợp lệ.", 502)\n    if not isinstance(payload, dict):\n        raise ApiError("Phản hồi VirusTotal không hợp lệ.", 502)\n    return payload\n\n\n@app.post("/api/scan/url")\n@auth\ndef scan_url_virustotal():\n    """Submit/check a visible chat URL via VirusTotal after explicit user opt-in."""\n    rate_limit(("virustotal_url", g.user["id"]), 12, per=60)\n    if not VIRUSTOTAL_API_KEY:\n        raise ApiError("Máy chủ chưa cấu hình VIRUSTOTAL_API_KEY.", 503)\n    request_data = body()\n    url = validate_public_http_url(request_data.get("url", ""))\n    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")\n    headers = {"x-apikey": VIRUSTOTAL_API_KEY, "Accept": "application/json", "User-Agent": "ScamShieldVN/1.0"}\n    report_request = urllib.request.Request(\n        "https://www.virustotal.com/api/v3/urls/" + url_id,\n        headers=headers, method="GET",\n    )\n    try:\n        with urllib.request.urlopen(report_request, timeout=12) as response:\n            payload = virustotal_json_response(response)\n    except urllib.error.HTTPError as exc:\n        if exc.code == 404:\n            submit_request = urllib.request.Request(\n                "https://www.virustotal.com/api/v3/urls",\n                data=urlencode({"url": url}).encode("utf-8"),\n                headers={**headers, "Content-Type": "application/x-www-form-urlencoded"},\n                method="POST",\n            )\n            try:\n                with urllib.request.urlopen(submit_request, timeout=12) as response:\n                    submitted = virustotal_json_response(response)\n                analysis_id = str((submitted.get("data") or {}).get("id", ""))[:200]\n                return jsonify(\n                    status="pending", verdict="pending", analysis_id=analysis_id,\n                    malicious=0, suspicious=0, harmless=0, undetected=0,\n                    note="Đã gửi đường link tới VirusTotal để quét; kết quả hiện chưa sẵn sàng."\n                ), 202\n            except urllib.error.HTTPError as submit_error:\n                if submit_error.code == 429:\n                    raise ApiError("VirusTotal đang giới hạn số lượt quét. Hãy thử lại sau.", 429)\n                if submit_error.code in (401, 403):\n                    raise ApiError("VirusTotal từ chối khóa API; quản trị viên cần kiểm tra VIRUSTOTAL_API_KEY.", 503)\n                raise ApiError("Không gửi được đường link tới VirusTotal.", 502)\n            except ApiError:\n                raise\n            except Exception:\n                app.logger.warning("VirusTotal URL submission failed")\n                raise ApiError("Không kết nối được VirusTotal.", 502)\n        if exc.code == 429:\n            raise ApiError("VirusTotal đang giới hạn số lượt quét. Hãy thử lại sau.", 429)\n        if exc.code in (401, 403):\n            raise ApiError("VirusTotal từ chối khóa API; quản trị viên cần kiểm tra VIRUSTOTAL_API_KEY.", 503)\n        raise ApiError("Không đọc được kết quả VirusTotal.", 502)\n    except ApiError:\n        raise\n    except Exception:\n        app.logger.warning("VirusTotal URL report request failed")\n        raise ApiError("Không kết nối được VirusTotal.", 502)\n\n    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}\n    attributes = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}\n    stats = attributes.get("last_analysis_stats") if isinstance(attributes.get("last_analysis_stats"), dict) else {}\n    def stat_count(name):\n        try:\n            return max(0, min(100000, int(stats.get(name, 0) or 0)))\n        except (TypeError, ValueError):\n            return 0\n    malicious = stat_count("malicious")\n    suspicious = stat_count("suspicious")\n    harmless = stat_count("harmless")\n    undetected = stat_count("undetected")\n    verdict = "malicious" if malicious > 0 else "suspicious" if suspicious > 0 else "no_detection"\n    note = (\n        f"VirusTotal ghi nhận {malicious} nguồn độc hại, {suspicious} nguồn nghi ngờ, "\n        f"{harmless} nguồn đánh giá an toàn và {undetected} nguồn chưa phát hiện."\n    )\n    return jsonify(\n        status="complete", verdict=verdict, malicious=malicious, suspicious=suspicious,\n        harmless=harmless, undetected=undetected, total=malicious + suspicious + harmless + undetected,\n        note=note, source="VirusTotal"\n    )\n\n\n# ----------------------------------------------------------------- phân tích video call\n@app.post("/api/analyze/video")\n@auth\ndef analyze_video_frames():\n    """Analyze a small, consented batch of face-crop samples from an active video call."""\n    rate_limit(("analyze_video", g.user["id"]), 8, per=60)\n    if not provider_is_configured():\n        raise ApiError("Chưa cấu hình nhà cung cấp AI trên máy chủ.", 503)\n    request_data = body()\n    frames = request_data.get("frames")\n    if not isinstance(frames, list) or not 3 <= len(frames) <= MAX_VIDEO_FRAMES:\n        raise ApiError("Cần gửi từ 3 đến 12 khung hình đã lấy mẫu.")\n    try:\n        duration_ms = int(request_data.get("duration_ms", 0))\n    except (TypeError, ValueError):\n        raise ApiError("Thời lượng video không hợp lệ.")\n    if duration_ms < 1000 or duration_ms > 30000:\n        raise ApiError("Thời lượng đoạn video phải từ 1 đến 30 giây.")\n    content = []\n    total_bytes = 0\n    timestamps = []\n    for frame in frames:\n        if not isinstance(frame, dict):\n            raise ApiError("Định dạng khung hình không hợp lệ.")\n        mime = str(frame.get("mime", "image/jpeg")).lower()\n        if mime not in ("image/jpeg", "image/png", "image/webp"):\n            raise ApiError("Khung hình chỉ hỗ trợ JPEG, PNG hoặc WebP.")\n        encoded = str(frame.get("data", "")).strip()\n        if encoded.startswith("data:"):\n            encoded = encoded.split(",", 1)[-1]\n        try:\n            image_bytes = base64.b64decode(encoded, validate=True)\n        except Exception:\n            raise ApiError("Không đọc được dữ liệu khung hình.")\n        if not image_bytes or len(image_bytes) > MAX_VIDEO_FRAME_BYTES:\n            raise ApiError("Mỗi khung hình phải nhỏ hơn 450 KB.")\n        total_bytes += len(image_bytes)\n        if total_bytes > MAX_VIDEO_TOTAL_BYTES:\n            raise ApiError("Tổng dữ liệu video vượt giới hạn 3 MB.")\n        try:\n            timestamp_ms = int(frame.get("timestamp_ms", -1))\n        except (TypeError, ValueError):\n            timestamp_ms = -1\n        if timestamp_ms < 0 or timestamp_ms > duration_ms or (timestamps and timestamp_ms <= timestamps[-1]):\n            raise ApiError("Mốc thời gian khung hình không hợp lệ.")\n        timestamps.append(timestamp_ms)\n        content.append({\n            "type": "image",\n            "source": {"type": "base64", "media_type": mime, "data": base64.b64encode(image_bytes).decode("ascii")},\n        })\n    content.append({\n        "type": "text",\n        "text": (\n            "Đánh giá chuỗi ảnh crop khuôn mặt theo đúng thứ tự. Mốc thời gian (ms): "\n            + ", ".join(str(item) for item in timestamps)\n            + ". Chỉ trả về JSON theo schema trong system prompt."\n        ),\n    })\n    ai_started = time.perf_counter()\n    raw_ai = ai_generate(VIDEO_SYSTEM, content, max_tokens=400)\n    ai = parse_json(raw_ai)\n    ai_ok = isinstance(ai, dict) and isinstance(ai.get("fake_probability"), (int, float))\n    if not ai_ok:\n        reason = gemini_failure_reason() or "Nhà cung cấp AI không trả về kết quả phân tích chuỗi khung hình hợp lệ."\n        record_ai_status("chat", "failure", ai_started, f"Phân tích video call ({len(frames)} khung, {total_bytes} byte). Không lưu ảnh.", reason, gemini_failure_code())\n        raise ApiError("AI server chưa phân tích được chuỗi khung hình. Hãy thử lại sau.", 502)\n    probability = max(0.0, min(1.0, float(ai["fake_probability"])))\n    verdict = "likely_fake" if probability >= 0.65 else "suspicious" if probability >= 0.35 else "likely_real"\n    note = str(ai.get("note", ""))[:500] or "Chưa thấy dấu hiệu rõ ràng; mẫu khung hình còn thưa."\n    confidence = str(ai.get("confidence", "LOW")).upper()\n    if confidence not in ("LOW", "MEDIUM", "HIGH") or len(frames) < 8:\n        confidence = "LOW"\n    record_ai_status("chat", "success", ai_started, f"Phân tích video call ({len(frames)} khung, {total_bytes} byte). Không lưu ảnh.")\n    return jsonify(\n        verdict=verdict, score=round(probability, 3), frames_analyzed=len(frames),\n        duration_ms=duration_ms, confidence=confidence, note=note, ai=True\n    )\n'''
    route_block = route_block.replace(r"\n", "\n")
    text = replace_once(text, "\n\nstart_news_worker()\n", route_block + "\n\nstart_news_worker()\n",
                        "video and VirusTotal routes")
    server_path.write_text(text, encoding="utf-8")


def patch_readme(readme_path: Path) -> None:
    text = readme_path.read_text(encoding="utf-8")
    text += (
        "\\n\\n### VirusTotal URL checking\\n\\n"
        + "The authenticated POST endpoint /api/scan/url accepts a visible HTTP(S) URL only after the app's separate user opt-in. "
        + "Configure VIRUSTOTAL_API_KEY in the server environment or .env file. The key is never embedded in the Android APK. "
        + "Private/local addresses are rejected. A pending result means VirusTotal has not finished scanning; no detections do not prove a URL is safe. "
        + "The server does not store the submitted URL.\\n"
        + "\\n### Video call analysis\\n\\n"
        + "POST /api/analyze/video accepts 3 to 12 sampled face crops, up to 3 MB total, from a MediaProjection session explicitly started by the user. "
        + "Images are not stored. Sparse samples are only an AI indicator, not a validated deepfake determination.\\n"
        + "\\n### Security\\n\\n"
        + "Do not include data/secret.key, data/scamshield.db, .env files, or API keys in a public ZIP. "
        + "If a session-signing secret was exposed, set a new long random SECRET_KEY in .env; existing sessions will need to sign in again. "
        + "The database is initialized automatically on first start, so back up any private server database separately before replacing a local deployment.\\n"
    )
    readme_path.write_text(text, encoding="utf-8")

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    candidates = [p for p in args.root.rglob("server.py") if p.parent.name == "server"]
    if len(candidates) != 1:
        raise SystemExit(f"Expected one server/server.py; found {len(candidates)}")
    server_path = candidates[0]
    patch_server(server_path)
    readme_path = server_path.parent / "README.md"
    if readme_path.exists():
        patch_readme(readme_path)
    print(f"Patched {server_path.relative_to(args.root)}")
    if readme_path.exists():
        print(f"Patched {readme_path.relative_to(args.root)}")


if __name__ == "__main__":
    main()
