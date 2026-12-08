"""Optional Flask endpoint for server-side VirusTotal URL reputation checks.

Only SHA-256 URL fingerprints and VirusTotal analysis IDs are cached in memory.
Raw URLs are not written to disk or logged. Never put the API key in the Android app.
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from urllib.parse import urlencode, urlparse

from flask import g, jsonify, request


_WINDOW_SECONDS = 60.0
_MAX_API_REQUESTS_PER_WINDOW = 4  # VirusTotal Public API default request allowance
_CACHE_TTL_SECONDS = 30 * 60
_PENDING_TTL_SECONDS = 5 * 60
_lock = threading.Lock()
_api_hits = deque()
_cache = {}


class _QuotaExceeded(Exception):
    pass


def _take_api_slot():
    now = time.monotonic()
    with _lock:
        while _api_hits and now - _api_hits[0] >= _WINDOW_SECONDS:
            _api_hits.popleft()
        if len(_api_hits) >= _MAX_API_REQUESTS_PER_WINDOW:
            raise _QuotaExceeded()
        _api_hits.append(now)


def _request_vt(path, method="GET", form=None, api_key=""):
    _take_api_slot()
    url = "https://www.virustotal.com/api/v3/" + path.lstrip("/")
    data = urlencode(form).encode("utf-8") if form is not None else None
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
        "User-Agent": "ScamShieldVN/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=12) as response:
            raw = response.read(512 * 1024)
            return response.status, json.loads(raw.decode("utf-8")) if raw else {}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(64 * 1024)
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            parsed = {}
        return exc.code, parsed
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return 0, {}


def _validate_url(raw):
    value = str(raw or "").strip()
    if not value or len(value) > 2048:
        return None, "invalid"

    try:
        parsed = urlparse(value)
    except Exception:
        return None, "invalid"

    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return None, "invalid"
    if parsed.username is not None or parsed.password is not None:
        return None, "skipped_private"
    # Query and fragment values frequently contain personal/session/invitation tokens.
    if parsed.query or parsed.fragment:
        return None, "skipped_private"

    host = parsed.hostname.lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".local"):
        return None, "skipped_private"

    try:
        ipaddress.ip_address(host)
        # Avoid submitting raw IP-address URLs to a public reputation service.
        return None, "skipped_private"
    except ValueError:
        pass

    if "." not in host:
        return None, "invalid"

    path = parsed.path or "/"
    if re.search(
        r"(?i)(?:^|/)(?:reset|invite|invitation|verify|verification|auth|login|token|session|password|otp)(?:/|$)",
        path,
    ):
        return None, "skipped_private"
    if re.search(r"/[A-Za-z0-9_-]{40,}(?:/|$)", path):
        return None, "skipped_private"

    # Never dereference the target URL; the server communicates only with VirusTotal.
    return parsed.scheme.lower() + "://" + parsed.netloc + path, "ok"


def _stats_result(stats, host, analysis_date=None):
    stats = stats if isinstance(stats, dict) else {}
    names = ("malicious", "suspicious", "undetected", "harmless", "timeout")
    counts = {name: max(0, int(stats.get(name, 0) or 0)) for name in names}

    if counts["malicious"] > 0:
        status = "malicious"
    elif counts["suspicious"] > 0:
        status = "suspicious"
    elif sum(counts.values()) >= 5:
        status = "no_detection"
    else:
        status = "unknown"

    return {
        "status": status,
        "host": host,
        **counts,
        "analysis_date": analysis_date,
        "message": (
            "Không có công cụ nào trong kết quả hiện tại đánh dấu URL này; điều đó không bảo đảm an toàn."
            if status == "no_detection"
            else ""
        ),
    }


def _cached(fingerprint):
    now = time.time()
    with _lock:
        item = _cache.get(fingerprint)
        if not item:
            return None
        ttl = _PENDING_TTL_SECONDS if item.get("status") == "pending" else _CACHE_TTL_SECONDS
        if now - item.get("updated_at", 0) > ttl:
            _cache.pop(fingerprint, None)
            return None
        return dict(item)


def _save(fingerprint, result, analysis_id=None):
    with _lock:
        _cache[fingerprint] = {
            **result,
            "analysis_id": analysis_id,
            "updated_at": time.time(),
        }
        if len(_cache) > 2000:
            oldest = min(_cache, key=lambda key: _cache[key].get("updated_at", 0))
            _cache.pop(oldest, None)


def _check_url(url, api_key):
    host = urlparse(url).hostname or ""
    fingerprint = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cached = _cached(fingerprint)

    if cached and cached.get("status") != "pending":
        return {key: value for key, value in cached.items() if key not in ("analysis_id", "updated_at")}

    try:
        if cached and cached.get("analysis_id"):
            code, payload = _request_vt("analyses/" + cached["analysis_id"], api_key=api_key)
            if code == 0:
                return {"status": "unavailable", "host": host, "message": "Không kết nối được VirusTotal."}
            if code == 429:
                return {"status": "rate_limited", "host": host, "message": "VirusTotal đã chạm giới hạn request/phút."}
            if code != 200:
                return {"status": "unavailable", "host": host, "message": "VirusTotal tạm thời không trả được kết quả."}

            data = payload.get("data", {}) if isinstance(payload, dict) else {}
            attrs = data.get("attributes", {}) if isinstance(data, dict) else {}
            if attrs.get("status") != "completed":
                result = {"status": "pending", "host": host, "message": "VirusTotal vẫn đang phân tích URL."}
                _save(fingerprint, result, cached["analysis_id"])
                return result

            result = _stats_result(attrs.get("stats"), host, attrs.get("date"))
            _save(fingerprint, result)
            return result

        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        code, payload = _request_vt("urls/" + url_id, api_key=api_key)
        if code == 200:
            data = payload.get("data", {}) if isinstance(payload, dict) else {}
            attrs = data.get("attributes", {}) if isinstance(data, dict) else {}
            result = _stats_result(attrs.get("last_analysis_stats"), host, attrs.get("last_analysis_date"))
            _save(fingerprint, result)
            return result

        if code == 429:
            return {"status": "rate_limited", "host": host, "message": "VirusTotal đã chạm giới hạn request/phút."}
        if code == 0:
            return {"status": "unavailable", "host": host, "message": "Không kết nối được VirusTotal."}
        if code != 404:
            return {"status": "unavailable", "host": host, "message": "VirusTotal tạm thời không khả dụng."}

        post_code, post_payload = _request_vt("urls", method="POST", form={"url": url}, api_key=api_key)
        if post_code == 429:
            return {"status": "rate_limited", "host": host, "message": "VirusTotal đã chạm giới hạn request/phút."}
        if post_code not in (200, 201):
            return {"status": "unavailable", "host": host, "message": "Không gửi được URL để phân tích trên VirusTotal."}

        data = post_payload.get("data", {}) if isinstance(post_payload, dict) else {}
        analysis_id = str(data.get("id", "")).strip() if isinstance(data, dict) else ""
        if not analysis_id or len(analysis_id) > 300:
            return {"status": "unavailable", "host": host, "message": "VirusTotal không trả mã phân tích hợp lệ."}

        result = {"status": "pending", "host": host, "message": "Đã gửi URL; VirusTotal đang phân tích."}
        _save(fingerprint, result, analysis_id)
        return result

    except _QuotaExceeded:
        return {
            "status": "rate_limited",
            "host": host,
            "message": "ScamShield đã chạm giới hạn 4 request/phút của VirusTotal Public API.",
        }
    except Exception:
        # Deliberately do not log the URL or any chat text.
        return {"status": "unavailable", "host": host, "message": "Không thể hoàn tất kiểm tra VirusTotal."}


def register_virustotal_routes(app, auth, rate_limit, body, ApiError):
    """Register POST /api/security/url-check after the host app has defined auth helpers."""
    if "security_url_check_vt" in app.view_functions:
        return

    def security_url_check():
        rate_limit(("vt_url", g.user["id"]), 8)
        api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
        if not api_key:
            return jsonify(
                status="unavailable",
                error="Máy chủ chưa cấu hình VIRUSTOTAL_API_KEY.",
                message="Chưa cấu hình VirusTotal API key ở máy chủ.",
            ), 503

        safe_url, reason = _validate_url(body().get("url", ""))
        if reason == "skipped_private":
            return jsonify(
                status="skipped_private",
                message="Đã bỏ qua URL có thể chứa thông tin riêng tư.",
            )
        if reason != "ok" or not safe_url:
            raise ApiError("URL không hợp lệ hoặc không được hỗ trợ.")

        return jsonify(_check_url(safe_url, api_key))

    app.add_url_rule(
        "/api/security/url-check",
        endpoint="security_url_check_vt",
        view_func=auth(security_url_check),
        methods=["POST"],
    )
