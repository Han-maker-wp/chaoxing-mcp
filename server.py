"""Chaoxing (Xuexitong) MCP server — direct HTTP with a persistent cookie session.

Tools (all read-only against Chaoxing; never submits homework):
  xt_login()                                AES login, cookie jar persisted to disk
  xt_courses()                              all courses [{courseId, clazzId, cpi, name, teacher}]
  xt_homework(course, status?)              homework list for one course (name substring or id)
  xt_homework_all(status?)                  scan every course with cached enc, nearest due first
  xt_homework_detail(url, raw?, max_chars?) fetch homework detail and parse structured questions
  xt_seed_enc(url | course_id+stuenc+work_enc)
                                            cache a course's enc pair (one-time, stable)
  xt_page_text(url, max_chars?)             fetch any *.chaoxing.com page as cleaned text

Login (reverse-engineered from passport2 login.js, 2026-09):
  POST https://passport2.chaoxing.com/fanyalogin with AES-CBC(phone) and
  AES-CBC(password); key = iv = "u2oh6Vu^HWe4_AES", PKCS7, Base64 out.

Account source (first match wins):
  1. env XT_PHONE and XT_PASSWORD
  2. env XT_ACCOUNT_FILE — markdown with '账号（手机号） | ...' and '密码 | ...' rows
  3. ../账号信息.md relative to this file (original local layout)

Storage location (first match wins):
  1. env XT_COOKIE_FILE / XT_ENC_FILE
  2. env XT_DATA_DIR (e.g. ~/.xuexitong-cli/profiles/default to share with cli-xuexitong)
  3. directory containing this file

Protocol: newline-delimited JSON-RPC 2.0 over stdio (MCP stdio transport).
"""

from __future__ import annotations

import base64
import datetime as _dt
import html as html_lib
import json
import os
import re
import sys
import tempfile
import time
from urllib.parse import parse_qs, urljoin, urlparse

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

SERVER_NAME = "chaoxing-mcp"
SERVER_VERSION = "1.1.0"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

HERE = os.path.dirname(os.path.abspath(__file__))
COOKIE_FILE = os.path.join(HERE, "cookies.json")
ENC_FILE = os.path.join(HERE, "enc_map.json")
KEY = b"u2oh6Vu^HWe4_AES"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)

LOGIN_PAGE = "https://passport2.chaoxing.com/login"
LOGIN_API = "https://passport2.chaoxing.com/fanyalogin"
PROBE_URL = "https://i.chaoxing.com/base"
COURSE_LIST_API = "https://mooc1-1.chaoxing.com/visit/courselistdata"
WORK_LIST_API = "https://mooc1.chaoxing.com/mooc2/work/list"

SESSION_VERIFY_TTL = 300.0  # seconds before re-probing i.chaoxing.com/base
MAX_PAGE_CHARS = 50000

_ACCOUNT_PHONE = re.compile(r"账号（手机号）[ \t]*[|｜][ \t]*(\d{6,15})")
_ACCOUNT_PHONE_ALT = re.compile(r"(?:手机号|账号|username)[ \t]*[|｜:：][ \t]*(\d{6,15})", re.I)
_ACCOUNT_PWD = re.compile(r"密码[ \t]*[|｜:：][ \t]*([^\s|｜]+)")

_LI_COURSE = re.compile(r'<li[^>]*\sclass="(?:[^"]*\s)?course(?:\s[^"]*)?"[^>]*>', re.I)
_COURSE_ID = re.compile(r'courseId\s*=\s*["\']?(\d+)', re.I)
_CLAZZ_ID = re.compile(r'clazzId\s*=\s*["\']?(\d+)', re.I)
_PERSON_ID = re.compile(r'personId\s*=\s*["\']?(\d+)', re.I)
_NAME_TAG = re.compile(r'<span[^>]*class="[^"]*course-name[^"]*"[^>]*>', re.I)
_ATTR_TITLE = re.compile(r'\btitle="([^"]{1,160})"', re.I)
_NAME_SPAN = re.compile(r'class="[^"]*course-name[^"]*"[^>]*>([^<]{1,160})<', re.I)
_NAME_ANCHOR = re.compile(r'<h3[^>]*>.*?<a[^>]*>\s*([^<]{1,160})\s*</a>', re.I | re.S)
_TEACHER = re.compile(r'<p\s+class="line2"\s+title="([^"]{1,60})"', re.I)

_WORK_PATH_RE = r"work/(?:task|dowork|view|doHomeWorkNew|selectWorkQuestion\w*)"
_LI_TASK = re.compile(rf'<li[^>]*(?:data|aria-label)\s*=\s*"[^"]*{_WORK_PATH_RE}[^"]*"[^>]*>', re.I)
_DATA_ATTR = re.compile(rf'data\s*=\s*"([^"]*{_WORK_PATH_RE}[^"]*)"', re.I)
_ARIA = re.compile(r'aria-label\s*=\s*"([^"]*)"')
_REMAIN = re.compile(
    r"(剩余\s*\d+\s*(?:天|小时|时|分钟|分)(?:\s*\d+\s*(?:小时|时|分钟|分))?(?:\s*\d+\s*(?:分钟|分))?|已过期|已结束)"
)
_DEADLINE = re.compile(r"(?:截止时间|截止日期)\s*[:：]?\s*(\d{4}-\d{1,2}-\d{1,2}(?:\s+\d{1,2}:\d{2})?)")
_DATE = re.compile(r"(\d{4}-\d{1,2}-\d{1,2}(?:\s+\d{1,2}:\d{2})?)")
_KNOWN_STATUS = ("未交", "已交", "待批阅", "已批阅", "已完成", "未开始")

_DROP_HTML = re.compile(r"<(script|style|noscript|svg)\b.*?</\1>", re.S | re.I)
_BLOCK_HTML = re.compile(
    r"</?(?:p|div|br|li|tr|h[1-6]|section|article|header|footer|table|ul|ol|blockquote)\b[^>]*>",
    re.I,
)
_CELL_HTML = re.compile(r"</t[dh]>", re.I)
_TAG_ALL = re.compile(r"<!--.*?-->|</?[a-zA-Z][^>]*>", re.S)

_DETAIL_TITLE = re.compile(r'<h2[^>]*class="[^"]*mark_title[^"]*"[^>]*>(.*?)</h2>', re.S | re.I)
_DETAIL_HEAD = re.compile(r'<div[^>]*class="[^"]*detailsHead[^"]*"[^>]*>', re.I)
_DETAIL_TABLE = re.compile(r'<div[^>]*class="[^"]*mark_table[^"]*"[^>]*>', re.I)
_FORM_END = re.compile(r"</form>", re.I)
_META_ROW = re.compile(r"<span[^>]*>([^<]{1,40})</span>", re.I)
_META_TIME = re.compile(r"作答开始时间\s*[:：]?\s*<em>([^<]+)</em>", re.I)
_GROUP = re.compile(r"([一二三四五六七八九十]+\.\s*[^<（(]{1,24}[（(]\s*共\s*\d+\s*题[^）)]*[）)])")
_Q_OPEN = re.compile(
    r'<(div)[^>]*class="[^"]*(?:questionLi|singleQuesId)[^"]*"[^>]*>',
    re.I,
)
_Q_DATA = re.compile(r'\bdata="(\d+)"', re.I)
_Q_ARIA = re.compile(r'aria-label="题目\s*([^"]*)"', re.I)
_Q_TYPENAME = re.compile(r'\btypeName="([^"]{1,20})"', re.I)
_H3 = re.compile(r'<h3[^>]*class="[^"]*mark_name[^"]*"[^>]*>(.*?)</h3>', re.S | re.I)
_STEM_FALLBACK_OPEN = re.compile(
    r'<(div|h3|h4|p|span)[^>]*class="(?:[^"]*\s)?(?:Zy_TItle|Cy_TItle|qtContent|mark_name)(?:\s[^"]*)?"[^>]*>',
    re.I,
)
_NEW_ZY_OPEN = re.compile(r'<([a-z0-9]+)[^>]*class="[^"]*newZy_TItle[^"]*"[^>]*>', re.I)
_Q_TYPE = re.compile(
    r'<span[^>]*class="[^"]*colorShallow[^"]*"[^>]*>\s*[（(]([^）)]{1,20})[）)]\s*</span>',
    re.I,
)
_TEXTAREA = re.compile(r"<textarea[^>]*>(.*?)</textarea>", re.S | re.I)
_ANSWER_DIV_OPEN = re.compile(r'<(div)[^>]*class="[^"]*eidtDiv[^"]*"[^>]*>', re.I)
_OPT_OPEN = re.compile(r'<(div)[^>]*class="[^"]*clearfix[^"]*"[^>]*>', re.I)
_OPT_NUM = re.compile(
    r'<span[^>]*class="([^"]*num_option[^"]*)"[^>]*>\s*([A-Ja-j]|对|错|√|×|T|F)\s*</span>',
    re.S | re.I,
)
_OPT_TEXT_OPEN = re.compile(r'<(div|p|span)[^>]*class="[^"]*answer_p[^"]*"[^>]*>', re.I)
_CY_UL_OPEN = re.compile(r'<(ul)[^>]*class="[^"]*Cy_ul[^"]*"[^>]*>', re.I)
_INLINE_OPT = re.compile(r'(?:^|\s)([A-J])[.、．]\s*([^\s].*?)(?=\s+[A-J][.、．]\s|$)', re.S)
_IMG_TAG = re.compile(r"""<img\b(?:"[^"]*"|'[^']*'|[^>"'])*>""", re.I)
_IMG_SRC = re.compile(r'\bsrc\s*=\s*["\']([^"\']+)["\']', re.I)
_IMG_ALT = re.compile(r'\balt\s*=\s*["\']([^"\']*)["\']', re.I)
_SCRIPT_BLOCK = re.compile(r"<script\b.*?</script>", re.S | re.I)
_JS_NOISE = re.compile(r"\b(var\s+\w+\s*=|function\s*\(|document\.|window\.|<%)")
_HTML_TAG_RE = re.compile(
    r"</?(?:p|br|div|span|strong|em|b|i|u|s|del|ins|sub|sup|font|a|img|ul|ol|li|"
    r"dl|dt|dd|table|thead|tbody|tfoot|tr|td|th|h[1-6]|pre|code|blockquote|hr|"
    r"section|article|header|footer|figure|figcaption|script|style|noscript|"
    r"iframe|label|input|textarea|math|mrow|mi|mo|mn|msup|msub|mfrac|mspace)\b[^>]*>",
    re.I,
)


def _cookie_path() -> str:
    if os.environ.get("XT_COOKIE_FILE"):
        return os.path.expanduser(os.environ["XT_COOKIE_FILE"])
    if os.environ.get("XT_DATA_DIR"):
        return os.path.join(os.path.expanduser(os.environ["XT_DATA_DIR"]), "cookies.json")
    return COOKIE_FILE


def _enc_path() -> str:
    if os.environ.get("XT_ENC_FILE"):
        return os.path.expanduser(os.environ["XT_ENC_FILE"])
    if os.environ.get("XT_DATA_DIR"):
        return os.path.join(os.path.expanduser(os.environ["XT_DATA_DIR"]), "enc_map.json")
    return ENC_FILE


def _atomic_write_json(path: str, data, *, mode: int | None = None) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=parent, prefix=".tmp_", suffix=".json")
    try:
        if mode is not None and os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_HTML_ENTITY_SEMI = re.compile(r"&(?:#\d+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", html_lib.unescape(text)).strip()


def _unescape_html_attr(text: str) -> str:
    """Unescape semicolon-terminated HTML entities (safe for URL attributes with &times=/&reg=)."""
    return _HTML_ENTITY_SEMI.sub(lambda m: html_lib.unescape(m.group(0)), text)


def mask_phone(phone: str) -> str:
    if len(phone) <= 4:
        return "*" * len(phone)
    return "*" * (len(phone) - 4) + phone[-4:]


def aes_enc(text: str) -> str:
    cipher = AES.new(KEY, AES.MODE_CBC, KEY)
    return base64.b64encode(cipher.encrypt(pad(text.encode("utf-8"), 16))).decode("ascii")


def normalize_url(url: str) -> str:
    url = re.sub(r"\s+", " ", url or "").strip()
    if url.startswith("//"):
        return "https:" + url
    if url.startswith("/"):
        return "https://mooc1.chaoxing.com" + url
    return url


def is_chaoxing_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.rstrip(".").lower()
    return host == "chaoxing.com" or host.endswith(".chaoxing.com")


def is_passport_url(url: str) -> bool:
    host = (urlparse(str(url)).hostname or "").rstrip(".").lower()
    return host == "passport2.chaoxing.com" or (
        host.startswith("passport2.") and is_chaoxing_host(host)
    )


def validate_chaoxing_url(url: str) -> str:
    """Normalize and validate that *url* targets *.chaoxing.com over http(s)."""
    if any(ch in (url or "") for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL contains forbidden control characters")
    target = normalize_url(url)
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme (must be http/https): {url!r}")
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise ValueError("URL credentials are not allowed")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL port: {exc}") from exc
    if not is_chaoxing_host(parsed.hostname):
        raise ValueError(
            f"refusing to send Chaoxing session to non-chaoxing host: {parsed.hostname!r}"
        )
    return target


def load_account() -> tuple[str, str]:
    """Return (phone, password). Env vars win; else parse an account markdown file."""
    phone = (os.environ.get("XT_PHONE") or "").strip()
    pwd = os.environ.get("XT_PASSWORD") or ""
    if phone and pwd:
        return phone, pwd
    path = os.environ.get("XT_ACCOUNT_FILE") or os.path.join(
        os.path.dirname(HERE), "账号信息.md"
    )
    norm = os.path.normpath(os.path.expanduser(path))
    if not os.path.isfile(norm):
        raise RuntimeError(
            "no account: set XT_PHONE/XT_PASSWORD or XT_ACCOUNT_FILE "
            f"(account file not found: {norm})"
        )
    with open(norm, encoding="utf-8", errors="replace") as f:
        txt = f.read()
    m_phone = _ACCOUNT_PHONE.search(txt) or _ACCOUNT_PHONE_ALT.search(txt)
    m_pwd = _ACCOUNT_PWD.search(txt)
    if not m_phone or not m_pwd:
        raise RuntimeError(
            "no account: set XT_PHONE/XT_PASSWORD or XT_ACCOUNT_FILE "
            "(markdown with '账号（手机号） | ...' and '密码 | ...' rows)"
        )
    return m_phone.group(1), m_pwd.group(1)


_session: requests.Session | None = None
_session_verified_at: float | None = None


def new_session() -> requests.Session:
    s = requests.Session()
    # Chaoxing is domestic; a dead local proxy must not break it. Opt in via XT_TRUST_ENV=1.
    s.trust_env = os.environ.get("XT_TRUST_ENV") == "1"
    s.headers.update({"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"})
    cfile = _cookie_path()
    if os.path.isfile(cfile):
        try:
            with open(cfile, encoding="utf-8") as f:
                jar = json.load(f)
            if isinstance(jar, dict):
                for dom, cookies in jar.items():
                    if isinstance(cookies, dict):
                        for k, v in cookies.items():
                            s.cookies.set(k, v, domain=dom)
        except Exception:
            pass
    return s


def save_cookies(s: requests.Session) -> None:
    jar: dict[str, dict[str, str]] = {}
    for c in s.cookies:
        jar.setdefault(c.domain, {})[c.name] = c.value
    _atomic_write_json(_cookie_path(), jar, mode=0o600)


def robust(s: requests.Session, method: str, url: str, tries: int = 4, **kw) -> requests.Response:
    """mooc1-1.chaoxing.com often RSTs the first connection; retry wins."""
    kw.setdefault("timeout", 30)
    last: Exception | None = None
    for i in range(tries):
        try:
            return getattr(s, method)(url, **kw)
        except requests.RequestException as e:
            last = e
            if i + 1 < tries:
                time.sleep(1.2 * (i + 1))
    assert last is not None
    raise last


def _request_chaoxing(
    s: requests.Session,
    method: str,
    url: str,
    *,
    max_redirects: int = 10,
    **kw,
) -> requests.Response:
    """Issue a Chaoxing request while validating every redirect hop BEFORE following it."""
    cur_method = method.lower()
    cur_url = validate_chaoxing_url(url)
    req_kw = dict(kw)
    req_kw["allow_redirects"] = False

    for _ in range(max_redirects + 1):
        r = robust(s, cur_method, cur_url, **req_kw)
        final_host = urlparse(str(getattr(r, "url", cur_url))).hostname
        if final_host and not is_chaoxing_host(final_host):
            raise RuntimeError(f"redirected outside *.chaoxing.com: {final_host!r}")
        headers = getattr(r, "headers", None) or {}
        location = headers.get("Location") or headers.get("location")
        if r.status_code in (301, 302, 303, 307, 308) and location:
            next_url = urljoin(str(getattr(r, "url", cur_url)), location)
            cur_url = validate_chaoxing_url(next_url)
            req_kw.pop("params", None)
            if r.status_code in (301, 302, 303) and cur_method == "post":
                cur_method = "get"
                req_kw.pop("data", None)
                req_kw.pop("json", None)
            continue
        return r
    raise RuntimeError(f"too many redirects (> {max_redirects}) for {url}")


def logged_in(s: requests.Session) -> bool:
    if len(s.cookies) == 0:
        return False
    try:
        r = _request_chaoxing(s, "get", PROBE_URL)
        return not is_passport_url(str(r.url))
    except Exception:
        return False


def _do_login(s: requests.Session) -> tuple[str, int]:
    global _session_verified_at
    phone, pwd = load_account()
    _request_chaoxing(s, "get", LOGIN_PAGE, timeout=20)
    r = _request_chaoxing(
        s,
        "post",
        LOGIN_API,
        data={
            "fid": "-1",
            "uname": aes_enc(phone),
            "password": aes_enc(pwd),
            "refer": "http%3A%2F%2Fi.mooc.chaoxing.com",
            "t": "true",
            "forbidotherlogin": "0",
            "validate": "",
            "doubleFactorLogin": "0",
            "independentId": "0",
            "independentNameId": "0",
        },
        timeout=20,
    )
    try:
        payload = r.json()
    except ValueError:
        raise RuntimeError(
            f"login endpoint returned non-JSON (HTTP {r.status_code}): {r.text[:150]}"
        ) from None
    if payload.get("status") is not True:
        msg = payload.get("msg") or payload.get("message") or r.text[:150]
        raise RuntimeError(f"login failed: {msg}")
    save_cookies(s)
    _session_verified_at = time.monotonic()
    return mask_phone(phone), len(s.cookies)


def ensure_session() -> requests.Session:
    global _session, _session_verified_at
    now = time.monotonic()
    if (
        _session is not None
        and len(_session.cookies) > 0
        and _session_verified_at is not None
        and (now - _session_verified_at) < SESSION_VERIFY_TTL
    ):
        return _session
    if _session is None:
        _session = new_session()
    if logged_in(_session):
        _session_verified_at = time.monotonic()
        return _session
    _do_login(_session)
    return _session


def _request_authed(method: str, url: str, **kw) -> requests.Response:
    """Issue a Chaoxing request; if redirected to passport2, re-login once and retry."""
    global _session_verified_at
    s = ensure_session()
    r = _request_chaoxing(s, method, url, **kw)
    if is_passport_url(str(r.url)):
        _session_verified_at = None
        _do_login(s)
        r = _request_chaoxing(s, method, url, **kw)
        if is_passport_url(str(r.url)):
            raise RuntimeError(
                "still redirected to passport2 login after re-login; captcha or 2FA may be required"
            )
    return r


def _has_valid_enc(enc_map: dict, course_id: str) -> bool:
    entry = enc_map.get(str(course_id))
    return (
        isinstance(entry, dict)
        and bool(str(entry.get("stuenc") or "").strip())
        and bool(str(entry.get("work_enc") or "").strip())
    )


def load_enc_map() -> dict:
    efile = _enc_path()
    if not os.path.isfile(efile):
        return {}
    try:
        with open(efile, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def parse_enc_url(url: str) -> tuple[str, str, str]:
    """Extract (course_id, stuenc, work_enc) from a mooc2/work/list URL."""
    cleaned = re.sub(r"&(?:amp|#0*38|#x0*26);", "&", (url or "").strip(), flags=re.I)
    qs = parse_qs(urlparse(cleaned).query)
    cid = (qs.get("courseId") or qs.get("courseid") or [""])[0].strip()
    stuenc = (qs.get("stuenc") or [""])[0].strip()
    work_enc = (qs.get("enc") or qs.get("work_enc") or [""])[0].strip()
    return cid, stuenc, work_enc


def parse_courses(html: str) -> list[dict]:
    if not html or "<li" not in html:
        return []
    starts = [m.start() for m in _LI_COURSE.finditer(html)]
    if not starts:
        starts = [m.start() for m in re.finditer(r"<li[^>]*courseId\s*=", html)]
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(html)
        block = html[start:end]
        cid = _COURSE_ID.search(block)
        clz = _CLAZZ_ID.search(block)
        if not (cid and clz):
            continue
        key = (cid.group(1), clz.group(1))
        if key in seen:
            continue
        seen.add(key)
        pid = _PERSON_ID.search(block)

        name = ""
        name_tag = _NAME_TAG.search(block)
        if name_tag:
            tm = _ATTR_TITLE.search(name_tag.group(0))
            if tm:
                name = _clean(tm.group(1))
        if not name:
            for pattern in (_NAME_SPAN, _NAME_ANCHOR):
                m = pattern.search(block)
                if m:
                    name = _clean(m.group(1))
                    if name:
                        break
        if not name:
            name = f"course-{cid.group(1)}"

        teacher = _TEACHER.search(block)
        out.append(
            {
                "courseId": cid.group(1),
                "clazzId": clz.group(1),
                "cpi": pid.group(1) if pid else "",
                "name": name,
                "teacher": _clean(teacher.group(1)) if teacher else "",
            }
        )
    return out


def list_courses(s: requests.Session | None = None) -> list[dict]:
    if s is None:
        r = _request_authed(
            "post",
            COURSE_LIST_API,
            data={
                "courseType": "1",
                "courseFolderId": "0",
                "courseFolderSize": "-1",
                "digest": "_all",
            },
        )
    else:
        r = _request_chaoxing(
            s,
            "post",
            COURSE_LIST_API,
            data={
                "courseType": "1",
                "courseFolderId": "0",
                "courseFolderSize": "-1",
                "digest": "_all",
            },
        )
    if is_passport_url(str(r.url)):
        raise RuntimeError("course list redirected to passport2 login")
    if r.status_code != 200:
        raise RuntimeError(f"course list returned HTTP {r.status_code}")
    return parse_courses(r.text)


def find_course(courses: list[dict], query: str) -> dict | None:
    q = (query or "").strip()
    if not q:
        return None
    for c in courses:
        if c["courseId"] == q:
            return c
    for c in courses:
        if c["name"] == q:
            return c
    ql = q.lower()
    for c in courses:
        if ql in c["name"].lower():
            return c
    return None


def parse_remaining_minutes(text: str) -> int | None:
    """Convert '剩余2天3小时15分钟' (or '剩余5小时30分') → total minutes; '已过期'/'已结束' → -1; else None."""
    if not text:
        return None
    if "已过期" in text or "已结束" in text:
        return -1
    if "剩余" not in text:
        return None
    days = re.search(r"(\d+)\s*天", text)
    hours = re.search(r"(\d+)\s*小?时", text)
    mins = re.search(r"(\d+)\s*分钟?", text)
    if not (days or hours or mins):
        return None
    return (
        (int(days.group(1)) * 1440 if days else 0)
        + (int(hours.group(1)) * 60 if hours else 0)
        + (int(mins.group(1)) if mins else 0)
    )


def item_due_minutes(item: dict, now: _dt.datetime | None = None) -> int | None:
    rem = parse_remaining_minutes(item.get("remaining", ""))
    if rem is not None:
        return rem
    dl = (item.get("deadline") or "").strip()
    if not dl:
        return None
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = _dt.datetime.strptime(dl, fmt)
            if fmt == "%Y-%m-%d":
                dt = dt.replace(hour=23, minute=59)
            ref = now or _dt.datetime.now()
            return int((dt - ref).total_seconds() // 60)
        except ValueError:
            continue
    return None


def sort_by_due(items: list[dict], now: _dt.datetime | None = None) -> list[dict]:
    def key(it: dict):
        mins = item_due_minutes(it, now=now)
        if mins is None:
            return (2, 0, it.get("title", ""))
        if mins < 0:
            return (1, mins, it.get("title", ""))
        return (0, mins, it.get("title", ""))

    return sorted(items, key=key)


def parse_work_list(html: str) -> list[dict]:
    if not html or not re.search(_WORK_PATH_RE, html, re.I):
        return []
    starts = [m.start() for m in _LI_TASK.finditer(html)]
    if not starts:
        starts = [m.start() for m in re.finditer(rf'data\s*=\s*"[^"]*{_WORK_PATH_RE}', html, re.I)]

    items: list[dict] = []
    seen: set[str] = set()
    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else len(html)
        block = html[start:end]

        data_m = _DATA_ATTR.search(block)
        url = normalize_url(_unescape_html_attr(data_m.group(1))) if data_m else ""
        qs = parse_qs(urlparse(url).query) if url else {}
        wid = (qs.get("workId") or qs.get("workid") or [""])[0]
        aid = (qs.get("answerId") or [""])[0]
        key = wid or url
        if key and key in seen:
            continue
        if key:
            seen.add(key)

        aria_m = _ARIA.search(block)
        raw_label = _clean(aria_m.group(1)) if aria_m else ""
        parts = re.split(r"[;；]", raw_label) if raw_label else [""]
        title = parts[0].strip()
        status = parts[1].strip() if len(parts) > 1 else ""

        plain = _clean(_TAG_ALL.sub(" ", block))
        rem = _REMAIN.search(plain)
        deadline = _DEADLINE.search(plain) or _DATE.search(plain)

        if not title:
            title = f"work-{wid}" if wid else "?"
        if not status:
            for known in _KNOWN_STATUS:
                if known in plain:
                    status = known
                    break

        items.append(
            {
                "title": title,
                "status": status or "?",
                "remaining": _clean(rem.group(1)) if rem else "",
                "deadline": deadline.group(1) if deadline else "",
                "workId": wid,
                "answerId": aid,
                "detail_url": url,
            }
        )
    return items


def html_to_text(html: str, max_chars: int = 6000) -> str:
    if not html:
        return ""
    limit = max(1, min(int(max_chars), MAX_PAGE_CHARS))
    txt = _DROP_HTML.sub(" ", html)
    txt = _BLOCK_HTML.sub("\n", txt)
    txt = _CELL_HTML.sub("\t", txt)
    txt = _TAG_ALL.sub(" ", txt)
    txt = html_lib.unescape(txt)
    txt = re.sub(r"[ \t\u00a0]+", " ", txt)
    txt = re.sub(r" *\n *", "\n", txt)
    txt = re.sub(r"\n{3,}", "\n\n", txt)
    return txt.strip()[:limit]


def _replace_img(m: re.Match) -> str:
    tag = m.group(0)
    src_m = _IMG_SRC.search(tag)
    alt_m = _IMG_ALT.search(tag)
    src = _unescape_html_attr(src_m.group(1)).strip() if src_m else ""
    alt = _clean(alt_m.group(1)) if alt_m else ""
    if src.startswith("//"):
        src = "https:" + src
    if alt and src:
        return f" [img: {alt} ({src})] "
    if src:
        return f" [img: {src}] "
    if alt:
        return f" [img: {alt}] "
    return " "


def _strip_tags(fragment: str, *, keep_imgs: bool = False) -> str:
    img_tokens: list[str] = []
    if keep_imgs and "<img" in fragment.lower():
        def _hold_img(m: re.Match) -> str:
            idx = len(img_tokens)
            img_tokens.append(_replace_img(m))
            return f"\x00IMG{idx}\x00"

        fragment = _IMG_TAG.sub(_hold_img, fragment)
    text = re.sub(r"<br\s*/?>", "\n", fragment, flags=re.I)
    text = re.sub(r"</p>", "\n", text, flags=re.I)
    text = _TAG_ALL.sub(" ", text)
    text = html_lib.unescape(text)
    for idx, token in enumerate(img_tokens):
        text = text.replace(f"\x00IMG{idx}\x00", token, 1)
    text = re.sub(r"[ \t\u00a0]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def _clean_answer(raw: str, *, is_textarea: bool = False) -> str:
    content = _unescape_html_attr(raw) if is_textarea else raw
    if is_textarea and not _HTML_TAG_RE.search(content):
        text = re.sub(r"[ \t\u00a0]+", " ", content)
        text = re.sub(r" *\n *", "\n", text)
        text = re.sub(r"\n{3,}", "\n\n", text).strip()
    else:
        text = _strip_tags(_SCRIPT_BLOCK.sub(" ", content), keep_imgs=True)
    if not text:
        return ""
    if _JS_NOISE.search(text) and len(text) < 400:
        return ""
    return text


def _extract_tag_span(fragment: str, open_match: re.Match) -> tuple[int, int, str]:
    """Return (outer_start, outer_end, inner_html) for *open_match*, respecting nested tags."""
    tag = open_match.group(1).lower()
    inner_start = open_match.end()
    depth = 1
    token_re = re.compile(rf"<(/?){tag}\b[^>]*>", re.I)
    for m in token_re.finditer(fragment, inner_start):
        if m.group(1):
            depth -= 1
            if depth == 0:
                return open_match.start(), m.end(), fragment[inner_start : m.start()]
        elif not m.group(0).endswith("/>"):
            depth += 1
    return open_match.start(), len(fragment), fragment[inner_start:]


def _find_question_blocks(body: str) -> list[str]:
    spans = [(*_extract_tag_span(body, m)[:2], m) for m in _Q_OPEN.finditer(body)]
    if not spans:
        return []
    blocks: list[str] = []
    covered_end = -1
    for i, (start, end, m) in enumerate(spans):
        if start < covered_end:
            continue
        nested = [s for s in spans[i + 1 :] if s[0] < end]
        if len(nested) >= 2:
            continue
        if len(nested) == 1:
            prefix = body[start : nested[0][0]]
            outer_has_own = bool(
                _Q_DATA.search(m.group(0))
                or _H3.search(prefix)
                or _STEM_FALLBACK_OPEN.search(prefix)
            )
            if not outer_has_own:
                continue
        blocks.append(body[start:end])
        covered_end = end
    return blocks


def _extract_options(block: str) -> list[dict]:
    options: list[dict] = []
    covered_end = -1
    for m in _OPT_OPEN.finditer(block):
        if m.start() < covered_end:
            continue
        start, end, _inner = _extract_tag_span(block, m)
        row = block[start:end]
        num_matches = list(_OPT_NUM.finditer(row))
        if not num_matches:
            continue
        if len(num_matches) > 1:
            # Outer wrapper (e.g. <div class="stem_answer clearfix">) containing multiple options.
            continue
        covered_end = end
        num_m = num_matches[0]
        cls, raw_choice = num_m.group(1), _clean(num_m.group(2))
        choice = raw_choice.upper() if re.fullmatch(r"[A-Ja-j]|T|F", raw_choice) else raw_choice
        txt_m = _OPT_TEXT_OPEN.search(row)
        text = _strip_tags(_extract_tag_span(row, txt_m)[2], keep_imgs=True) if txt_m else ""
        selected = bool(re.search(r"check_answ|check_answer|\bcur\b|\bactive\b", cls, re.I))
        options.append({"choice": choice, "text": text, "selected": selected})
    if options:
        return options

    # Legacy template: <ul class="Cy_ul"><li>A. ...</li></ul>
    ul_m = _CY_UL_OPEN.search(block)
    if ul_m:
        ul_inner = _extract_tag_span(block, ul_m)[2]
        for li_m in re.finditer(r"<(li)\b([^>]*)>", ul_inner, re.I):
            _s, _e, li_inner = _extract_tag_span(ul_inner, li_m)
            li_attrs = li_m.group(2)
            plain = _strip_tags(li_inner, keep_imgs=True)
            if not plain:
                continue
            cm = re.match(r"^([A-Ja-j])[.、．\s]+(.*)$", plain, re.S)
            if cm:
                ch, txt = cm.group(1).upper(), cm.group(2).strip()
            elif plain in ("对", "错", "正确", "错误", "√", "×"):
                ch, txt = plain, plain
            else:
                ch, txt = "", plain
            selected = bool(
                re.search(r"\b(?:check\w*|cur|active)\b", li_attrs, re.I)
                or re.search(r"\bchecked\b", li_inner, re.I)
            )
            options.append({"choice": ch, "text": txt, "selected": selected})
        if options:
            return options

    ad_m = _ANSWER_DIV_OPEN.search(block)
    if ad_m:
        plain = _strip_tags(_extract_tag_span(block, ad_m)[2], keep_imgs=True)
        found = _INLINE_OPT.findall(plain)
        if len(found) >= 2:
            return [{"choice": ch.upper(), "text": txt.strip(), "selected": False} for ch, txt in found]
    return []


def parse_work_detail(html: str, max_chars: int = 8000) -> dict:
    title_m = _DETAIL_TITLE.search(html)
    title = _strip_tags(title_m.group(1)) if title_m else ""

    starts = [m.start() for m in (_DETAIL_HEAD.search(html), _DETAIL_TABLE.search(html)) if m]
    body = ""
    if starts:
        begin = min(starts)
        slice_tail = html[begin:]
        last_q_end = 0
        for qm in _Q_OPEN.finditer(slice_tail):
            last_q_end = max(last_q_end, _extract_tag_span(slice_tail, qm)[1])
        end_m = _FORM_END.search(slice_tail, last_q_end) if last_q_end else _FORM_END.search(slice_tail)
        body = slice_tail[: end_m.end()] if end_m else slice_tail

    meta: dict[str, str] = {}
    for m in _META_ROW.finditer(body or html):
        label = _strip_tags(m.group(1))
        if ":" in label or "：" in label:
            parts = re.split(r"[:：]", label, maxsplit=1)
            meta[parts[0].strip()] = parts[1].strip() if len(parts) > 1 else ""
    t_m = _META_TIME.search(body or html)
    if t_m:
        meta["作答开始时间"] = _strip_tags(t_m.group(1))

    groups = [g.group(1).strip() for g in _GROUP.finditer(_strip_tags(body or html))]

    questions: list[dict] = []
    q_blocks = _find_question_blocks(body or html)
    for idx, block in enumerate(q_blocks):
        open_tag = _Q_OPEN.search(block)
        head = open_tag.group(0) if open_tag else ""
        qid_m = _Q_DATA.search(head)
        no_m = _Q_ARIA.search(head)
        tname_m = _Q_TYPENAME.search(head)
        qid = qid_m.group(1) if qid_m else ""
        no = _strip_tags(no_m.group(1)) if no_m else str(idx + 1)
        no = re.sub(r"[.．、]\s*$", "", no).strip() or str(idx + 1)

        h3 = _H3.search(block)
        if h3:
            stem_html = h3.group(1)
        else:
            fb = _STEM_FALLBACK_OPEN.search(block)
            stem_html = _extract_tag_span(block, fb)[2] if fb else ""

        type_m = _Q_TYPE.search(stem_html)
        new_zy_m = _NEW_ZY_OPEN.search(block)
        qtype = (
            _strip_tags(type_m.group(1))
            if type_m
            else (_clean(tname_m.group(1)) if tname_m else "")
        )
        if not qtype and new_zy_m:
            qtype = re.sub(r"[【】\s]", "", _strip_tags(_extract_tag_span(block, new_zy_m)[2]))

        stem = _strip_tags(stem_html, keep_imgs=True)
        stem = re.sub(r"^\d{1,3}(?:\.(?!\d)\s*|[、．]\s*|\s+(?=[(（]))", "", stem)
        if qtype:
            stem = stem.replace(f"({qtype})", "").replace(f"（{qtype}）", "").strip()

        options = _extract_options(block)

        ta_answers = [
            cleaned
            for ta in _TEXTAREA.finditer(block)
            if (cleaned := _clean_answer(ta.group(1), is_textarea=True))
        ]
        answer = " | ".join(ta_answers)
        if not answer and options:
            chosen = [o["choice"] for o in options if o["selected"]]
            if chosen:
                answer = "".join(chosen)
        if not answer and not options:
            ad_answers: list[str] = []
            ad_covered = -1
            for ad_m in _ANSWER_DIV_OPEN.finditer(block):
                if ad_m.start() < ad_covered:
                    continue
                _s, end, inner = _extract_tag_span(block, ad_m)
                ad_covered = end
                cleaned = _clean_answer(inner)
                if cleaned:
                    ad_answers.append(cleaned)
            answer = " | ".join(ad_answers)

        questions.append(
            {
                "qid": qid,
                "no": no,
                "type": qtype,
                "stem": stem,
                "options": options,
                "answer": answer,
            }
        )

    text = html_to_text(body or html, max_chars=max_chars)
    return {
        "title": title,
        "meta": meta,
        "groups": groups,
        "questions": questions,
        "text": text,
    }


def tool_login(_args: dict) -> list[dict]:
    global _session
    _session = new_session()
    masked, count = _do_login(_session)
    return [{"type": "text", "text": f"login ok ({masked}), cookies saved ({count})"}]


def _parse_max_chars(args: dict, default: int) -> int:
    val = args.get("max_chars")
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError("max_chars must be a positive integer")
    try:
        n = int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError("max_chars must be a positive integer") from exc
    if n <= 0:
        raise ValueError("max_chars must be a positive integer")
    return min(n, MAX_PAGE_CHARS)


def _parse_bool(val, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no", ""):
            return False
    raise ValueError(f"expected boolean value, got {val!r}")


def tool_courses(_args: dict) -> list[dict]:
    courses = list_courses()
    enc = load_enc_map()
    cached = sum(1 for c in courses if _has_valid_enc(enc, c["courseId"]))
    lines = [f"{len(courses)} courses ({cached} with cached enc):"]
    for c in courses:
        mark = " [enc]" if _has_valid_enc(enc, c["courseId"]) else ""
        teacher = f", teacher={c['teacher']}" if c.get("teacher") else ""
        lines.append(
            f"  {c['name']}  (courseId={c['courseId']}, classId={c['clazzId']}{teacher}){mark}"
        )
    return [{"type": "text", "text": "\n".join(lines)}]


def _format_when(it: dict) -> str:
    parts = [p for p in (it.get("deadline"), it.get("remaining")) if p]
    return " / ".join(parts)


def tool_homework(args: dict) -> list[dict]:
    query = str(args.get("course") or "").strip()
    if not query:
        raise ValueError("course is required (pass a course name substring or courseId)")
    status_filter = str(args.get("status") or "").strip()
    enc = load_enc_map()
    courses = list_courses()
    target = find_course(courses, query)
    if target is None:
        return [{"type": "text", "text": f"course '{query}' not found. Use xt_courses to list."}]
    if not _has_valid_enc(enc, target["courseId"]):
        return [
            {
                "type": "text",
                "text": (
                    f"no cached enc for courseId {target['courseId']} ({target['name']}). "
                    "One-time setup: open the course 作业 tab in a browser, copy the "
                    "work/list URL (or its stuenc & enc params), then call xt_seed_enc."
                ),
            }
        ]
    e = enc[target["courseId"]]
    r = _request_authed(
        "get",
        WORK_LIST_API,
        params={
            "courseId": target["courseId"],
            "classId": target["clazzId"],
            "cpi": target["cpi"],
            "ut": "s",
            "stuenc": str(e["stuenc"]).strip(),
            "enc": str(e["work_enc"]).strip(),
        },
    )
    if r.status_code != 200:
        raise RuntimeError(f"work list returned HTTP {r.status_code} for {target['name']}")
    items = parse_work_list(r.text)
    if status_filter and status_filter != "全部":
        items = [it for it in items if status_filter in it["status"]]
    lines = [f"{target['name']} — {len(items)} homework:"]
    for it in items:
        when = _format_when(it)
        when_s = f" ({when})" if when else ""
        wid_s = f" [workId={it['workId']}]" if it["workId"] else ""
        lines.append(f"  [{it['status']}] {it['title']}{when_s}{wid_s}")
        if it["detail_url"]:
            lines.append(f"      {it['detail_url']}")
    return [{"type": "text", "text": "\n".join(lines)}]


def tool_homework_all(args: dict) -> list[dict]:
    status_filter = str(args.get("status") or "").strip()
    enc = load_enc_map()
    courses = list_courses()
    scanned = 0
    skipped: list[str] = []
    errors: list[str] = []
    all_items: list[dict] = []

    for c in courses:
        if not _has_valid_enc(enc, c["courseId"]):
            skipped.append(f"{c['name']}({c['courseId']})")
            continue
        e = enc[c["courseId"]]
        try:
            r = _request_authed(
                "get",
                WORK_LIST_API,
                params={
                    "courseId": c["courseId"],
                    "classId": c["clazzId"],
                    "cpi": c["cpi"],
                    "ut": "s",
                    "stuenc": str(e["stuenc"]).strip(),
                    "enc": str(e["work_enc"]).strip(),
                },
            )
            if r.status_code != 200:
                errors.append(f"{c['name']}: HTTP {r.status_code}")
                continue
            scanned += 1
            for it in parse_work_list(r.text):
                all_items.append({**it, "course": c["name"], "courseId": c["courseId"]})
        except Exception as ex:
            errors.append(f"{c['name']}: {str(ex)[:80]}")

    if status_filter and status_filter != "全部":
        all_items = [it for it in all_items if status_filter in it["status"]]

    unsub = sort_by_due([it for it in all_items if "未交" in it["status"]])
    others = [it for it in all_items if "未交" not in it["status"]]

    lines = [f"全课程作业扫描（已扫描 {scanned}/{len(courses)} 门课，未交 {len(unsub)} 条）:"]
    if scanned == 0 and not errors:
        lines.append("  ⚠ 没有任何课程配置 enc，本次未实际扫描。请先对需要的课程调用 xt_seed_enc。")
    elif scanned == 0 and errors:
        lines.append("  ⚠ 所有已配置 enc 的课程均扫描失败，请检查网络或重新配置 enc。")
    for it in unsub:
        when = _format_when(it)
        when_s = f" ({when})" if when else ""
        lines.append(f"  [未交] {it['course']}: {it['title']}{when_s}")
        if it["detail_url"]:
            lines.append(f"      {it['detail_url']}")
    for it in others:
        when = _format_when(it)
        when_s = f" ({when})" if when else ""
        lines.append(f"  [{it['status']}] {it['course']}: {it['title']}{when_s}")
    if errors:
        lines.append("扫描失败:")
        for err in errors:
            lines.append(f"  [error] {err}")
    if skipped:
        preview = ", ".join(skipped[:10])
        more = f" 等共 {len(skipped)} 门" if len(skipped) > 10 else f"（共 {len(skipped)} 门）"
        lines.append(f"未配置 enc 已跳过: {preview}{more}")
    lines.append(f"—— 未交合计: {len(unsub)}")
    return [{"type": "text", "text": "\n".join(lines)}]


def tool_homework_detail(args: dict) -> list[dict]:
    url = validate_chaoxing_url(str(args.get("url") or ""))
    raw = _parse_bool(args.get("raw"), default=False)
    max_chars = _parse_max_chars(args, default=8000)
    r = _request_authed("get", url)
    if r.status_code != 200:
        raise RuntimeError(f"homework detail returned HTTP {r.status_code}")
    detail = parse_work_detail(r.text, max_chars=max_chars)
    if raw:
        return [{"type": "text", "text": detail["text"]}]
    lines = []
    if detail["title"]:
        lines.append(detail["title"])
    if detail["meta"]:
        lines.append("  " + "  ".join(f"{k}: {v}" for k, v in detail["meta"].items()))
    if detail["groups"]:
        lines.append("")
        for g in detail["groups"]:
            lines.append(g)
    if detail["questions"]:
        lines.append("")
        for q in detail["questions"]:
            head = f"{q['no']}. " + (f"({q['type']}) " if q["type"] else "")
            lines.append(head + q["stem"])
            for opt in q["options"]:
                mark = " [已选]" if opt["selected"] else ""
                label = f"{opt['choice']}. {opt['text']}" if opt["choice"] else opt["text"]
                lines.append(f"   {label}{mark}")
            ans_str = f"已作答: {q['answer']}" if q["answer"] else "未作答"
            lines.append(f"   → {ans_str}")
    else:
        lines.append("(未识别到标准题目容器，回退为清洗正文)")
        lines.append(detail["text"])
    out = "\n".join(lines).strip()
    if len(out) > max_chars:
        suffix = "\n...(truncated)"
        if max_chars > len(suffix):
            out = out[: max_chars - len(suffix)] + suffix
        else:
            out = out[:max_chars]
    return [{"type": "text", "text": out}]


def tool_seed_enc(args: dict) -> list[dict]:
    cid = str(args.get("course_id", "") or "").strip()
    stuenc = str(args.get("stuenc", "") or "").strip()
    work_enc = str(args.get("work_enc", "") or "").strip()
    raw_url = str(args.get("url", "") or "").strip()
    if raw_url:
        u_cid, u_stuenc, u_enc = parse_enc_url(raw_url)
        cid = cid or u_cid
        stuenc = stuenc or u_stuenc
        work_enc = work_enc or u_enc
    if not cid or not stuenc or not work_enc:
        raise ValueError(
            "xt_seed_enc requires (course_id, stuenc, work_enc) or a full work/list url "
            "containing courseId, stuenc, and enc query parameters"
        )
    enc = load_enc_map()
    prev = enc.get(cid) if isinstance(enc.get(cid), dict) else {}
    entry = {
        "stuenc": stuenc,
        "work_enc": work_enc,
        "added": time.strftime("%Y-%m-%d"),
    }
    if prev.get("course_name"):
        entry["course_name"] = prev["course_name"]
    enc[cid] = entry
    _atomic_write_json(_enc_path(), enc)
    return [{"type": "text", "text": f"enc cached for courseId {cid}"}]


def tool_page_text(args: dict) -> list[dict]:
    url = validate_chaoxing_url(str(args.get("url") or ""))
    max_chars = _parse_max_chars(args, default=6000)
    r = _request_authed("get", url)
    if r.status_code != 200:
        raise RuntimeError(f"page returned HTTP {r.status_code}")
    return [{"type": "text", "text": html_to_text(r.text, max_chars=max_chars)}]


_READONLY_ANN = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}
_LOCAL_WRITE_ANN = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS = {
    "xt_login": {
        "description": (
            "Login to Chaoxing (Xuexitong), persist cookies to disk. "
            "Credentials come from XT_PHONE/XT_PASSWORD env vars or an "
            "account markdown file. Other xt_* tools auto-login when the "
            "session is dead, so calling this explicitly is rarely needed."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    "xt_courses": {
        "description": (
            "List all enrolled courses with courseId/classId/teacher; marks which "
            "courses have cached enc (needed for xt_homework)."
        ),
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": _READONLY_ANN,
    },
    "xt_homework": {
        "description": (
            "List homework entries (title/status/deadline/remaining/workId/detail URL) "
            "for one course. Arg: course = course name substring or courseId; optional status "
            "filter (e.g. '未交'). Requires that course's enc to be seeded via xt_seed_enc."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "course": {"type": "string", "description": "Course name substring or courseId."},
                "status": {"type": "string", "description": "Optional status filter, e.g. 未交 / 已交."},
            },
            "required": ["course"],
        },
        "annotations": _READONLY_ANN,
    },
    "xt_homework_all": {
        "description": (
            "Scan homework across every course that has cached enc; highlights 未交 "
            "(unsubmitted) items sorted by nearest deadline first and reports skipped courses."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "description": "Optional status filter, e.g. 未交."},
            },
        },
        "annotations": _READONLY_ANN,
    },
    "xt_homework_detail": {
        "description": (
            "Fetch a Chaoxing homework detail/task URL (*.chaoxing.com only) and return "
            "structured questions (title, meta, groups, stems, options, saved answers) "
            "with modal and editor JS noise stripped."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Homework detail_url from xt_homework."},
                "raw": {"type": "boolean", "description": "Return cleaned plain text instead of structured questions."},
                "max_chars": {"type": "integer", "description": "Maximum text length (default 8000)."},
            },
            "required": ["url"],
        },
        "annotations": _READONLY_ANN,
    },
    "xt_seed_enc": {
        "description": (
            "Cache a course's stuenc/work_enc pair (stable per course+student). "
            "Pass either the full work/list URL from the browser (url=...) OR explicit "
            "course_id, stuenc, and work_enc."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Full mooc2/work/list URL containing courseId, stuenc, enc."},
                "course_id": {"type": "string"},
                "stuenc": {"type": "string"},
                "work_enc": {"type": "string"},
            },
        },
        "annotations": _LOCAL_WRITE_ANN,
    },
    "xt_page_text": {
        "description": (
            "Fetch any *.chaoxing.com URL with the logged-in session and return "
            "cleaned page text (non-chaoxing hosts are refused)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "max_chars": {"type": "integer", "description": "Maximum text length (default 6000)."},
            },
            "required": ["url"],
        },
        "annotations": _READONLY_ANN,
    },
}

_DISPATCH = {
    "xt_login": tool_login,
    "xt_courses": tool_courses,
    "xt_homework": tool_homework,
    "xt_homework_all": tool_homework_all,
    "xt_homework_detail": tool_homework_detail,
    "xt_seed_enc": tool_seed_enc,
    "xt_page_text": tool_page_text,
}


def handle(req) -> dict | None:
    if not isinstance(req, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
        }
    has_id = "id" in req
    rid = req.get("id")
    method = req.get("method")
    if not isinstance(method, str):
        if has_id:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32600, "message": "Invalid Request: missing method"},
            }
        return None

    if method.startswith("notifications/") or not has_id:
        return None
    if method == "initialize":
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "tools": [
                    {
                        "name": n,
                        "description": d["description"],
                        "inputSchema": d["inputSchema"],
                        "annotations": d["annotations"],
                    }
                    for n, d in TOOLS.items()
                ]
            },
        }
    if method == "tools/call":
        params = req.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32602, "message": "Invalid params: expected {name, arguments?}"},
            }
        name = params["name"]
        raw_args = params.get("arguments")
        if raw_args is None:
            args = {}
        elif not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32602, "message": "Invalid params: arguments must be an object"},
            }
        else:
            args = raw_args
        fn = _DISPATCH.get(name)
        if fn is None:
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "error": {"code": -32601, "message": f"unknown tool {name}"},
            }
        try:
            result = {"content": fn(args), "isError": False}
        except Exception as e:
            result = {
                "content": [{"type": "text", "text": f"[ERROR] {type(e).__name__}: {e}"}],
                "isError": True,
            }
        return {"jsonrpc": "2.0", "id": rid, "result": result}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    return {
        "jsonrpc": "2.0",
        "id": rid,
        "error": {"code": -32601, "message": f"method not found: {method}"},
    }


def _ensure_utf8_stdio() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass


def main() -> None:
    _ensure_utf8_stdio()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except Exception as e:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {e}"},
            }
        else:
            resp = handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
