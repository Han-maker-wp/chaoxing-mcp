"""Offline test suite for chaoxing-mcp (no live network requests)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import server  # noqa: E402


COURSE_HTML = """
<ul class="course-list">
  <li class="course clearfix" courseId="100001" clazzId="200001" personId="300001">
    <div class="course-cover">
      <a href="#" title="封面图"><img src="a.jpg"></a>
      <ul class="hanlde-list">
        <li class="quit-course quitCourseBtn">退课</li>
      </ul>
    </div>
    <div class="course-info">
      <h3><a href="#"><span title="高等数学 &amp; 线代" class="course-name overHidden2">高等数学 &amp; 线代</span></a></h3>
      <p class="margint10 line2" title="示例大学">示例大学</p>
      <p class="line2" title="张老师">张老师</p>
    </div>
  </li>
  <li class="course clearfix" courseId="100002" clazzId="200002" personId="300001">
    <div class="course-info">
      <h3><a href="#"><span class="course-name" title="English 3">English 3</span></a></h3>
    </div>
  </li>
  <li class="course clearfix" courseId="100001" clazzId="200001" personId="300001">
    <div class="course-info">
      <h3><a href="#"><span class="course-name" title="重复条目">重复条目</span></a></h3>
    </div>
  </li>
</ul>
"""

WORK_LIST_HTML = """
<ul class="work-list">
  <li aria-label="第二章习题；未交" data="https://mooc1.chaoxing.com/mooc-ans/mooc2/work/task?courseId=100001&amp;classId=200001&amp;workId=900001&amp;answerId=800001&amp;enc=deadbeef">
    <span class="fr">剩余 2 天 3 小时</span>
  </li>
  <li data="/mooc-ans/mooc2/work/task?courseId=100001&amp;workId=900002&amp;answerId=0" aria-label="第一章习题;已交">
    <span>截止时间：2026-11-01 23:59</span>
  </li>
  <li data="//mooc1.chaoxing.com/mooc-ans/mooc2/work/task?courseId=100001&amp;workId=900003&amp;answerId=0" aria-label="紧急测验;未交">
    <span class="fr">剩余5小时30分钟</span>
  </li>
  <li data="https://mooc1.chaoxing.com/mooc-ans/mooc2/work/task?courseId=100001&amp;workId=900001&amp;answerId=800001" aria-label="第二章习题;未交">
    <span>重复去重</span>
  </li>
</ul>
"""

WORK_DETAIL_HTML = """
<!DOCTYPE html>
<html>
<head><title>作业详情</title></head>
<body>
<div class="maskDiv">提示 知道了 暂时保存 提交</div>
<div class="detailsHead">
  <h2 class="mark_title">第二章 习题</h2>
  <div class="infoHead">
    <span>题量: 3</span>
    <span>满分: 100</span>
    <p>作答开始时间:<em>10-18 13:45</em></p>
  </div>
</div>
<div class="mark_table">
  <form>
    <h2 class="mark_group">一. 单选题（共2题，60分）</h2>
    <div class="padBom50 questionLi singleQuesId" typeName="单选题" data="501" aria-label="题目 1. ">
      <h3 class="mark_name">1. <span class="colorShallow">(单选题)</span><p>下列哪个是质数？</p></h3>
      <div class="stem_answer">
        <div class="clearfix"><span class="num_option">A</span><div class="answer_p"><p>4</p><div>补充说明</div></div></div>
        <div class="clearfix"><span class="num_option check_answ">B</span><div class="answer_p"><p>7</p></div></div>
        <textarea id="answer501"></textarea>
      </div>
    </div>
    <div class="padBom50 questionLi singleQuesId" typeName="单选题" data="502" aria-label="题目 2. ">
      <h3 class="mark_name">2. <span class="colorShallow">(单选题)</span><p>哪个数不是偶数？</p></h3>
      <div class="stem_answer">
        <div class="eidtDiv">A. 2　B. 4　C. 5　D. 8</div>
        <textarea id="answer502">var wordNum = ""; if (wordNum == "") {</textarea>
      </div>
    </div>
    <div class="padBom50 singleQuesId" data="503" aria-label="题目 3. ">
      <span class="newZy_TItle">【简答题】</span>
      <h3 class="mark_name">3. <p>简述牛顿法。</p></h3>
      <div class="stem_answer"><div class="eidtDiv">迭代求根</div></div>
    </div>
  </form>
</div>
</body>
</html>
"""


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("XT_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("XT_COOKIE_FILE", raising=False)
    monkeypatch.delenv("XT_ENC_FILE", raising=False)
    monkeypatch.delenv("XT_PHONE", raising=False)
    monkeypatch.delenv("XT_PASSWORD", raising=False)
    monkeypatch.delenv("XT_ACCOUNT_FILE", raising=False)
    monkeypatch.setattr(server, "_session", None)
    monkeypatch.setattr(server, "_session_verified_at", None)
    return tmp_path


# ------------------------------------------------------------------ crypto & account
def test_aes_roundtrip_and_cjk():
    for sample in ("13800000000", "secret!@#", "密码123"):
        token = server.aes_enc(sample)
        raw = server.base64.b64decode(token)
        plain = unpad(AES.new(server.KEY, AES.MODE_CBC, server.KEY).decrypt(raw), 16).decode("utf-8")
        assert plain == sample


def test_load_account_env_and_file(tmp_path, monkeypatch):
    monkeypatch.setenv("XT_PHONE", "13800001234")
    monkeypatch.setenv("XT_PASSWORD", "pass123")
    assert server.load_account() == ("13800001234", "pass123")

    monkeypatch.delenv("XT_PHONE")
    monkeypatch.delenv("XT_PASSWORD")
    acc = tmp_path / "account.md"
    acc.write_text("| 账号（手机号） | 13900005678 |\n| 密码 | hunter2 |\n", encoding="utf-8")
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(acc))
    assert server.load_account() == ("13900005678", "hunter2")


def test_load_account_missing_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(tmp_path / "missing.md"))
    with pytest.raises(RuntimeError, match="account file not found"):
        server.load_account()


# ------------------------------------------------------------------ URL validation / SSRF
@pytest.mark.parametrize(
    "good,expected_prefix",
    [
        ("https://mooc1.chaoxing.com/mooc2/work/list?a=1", "https://mooc1.chaoxing.com/"),
        ("https://chaoxing.com/base", "https://chaoxing.com/"),
        ("/mooc-ans/mooc2/work/task?workId=1", "https://mooc1.chaoxing.com/mooc-ans/"),
        ("//mooc1.chaoxing.com/foo", "https://mooc1.chaoxing.com/foo"),
    ],
)
def test_validate_chaoxing_url_allows_valid(good, expected_prefix):
    assert server.validate_chaoxing_url(good).startswith(expected_prefix)


@pytest.mark.parametrize(
    "bad",
    [
        "https://example.com/steal",
        "https://evil.com/chaoxing.com",
        "https://evil-chaoxing.com/path",
        "https://chaoxing.com.evil.com/path",
        "https://user:pass@mooc1.chaoxing.com/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "",
    ],
)
def test_validate_chaoxing_url_blocks_ssrf(bad):
    with pytest.raises(ValueError):
        server.validate_chaoxing_url(bad)


# ------------------------------------------------------------------ HTML parsing
def test_parse_courses_handles_quit_course_entities_and_dedup():
    courses = server.parse_courses(COURSE_HTML)
    assert len(courses) == 2
    assert courses[0]["courseId"] == "100001"
    assert courses[0]["name"] == "高等数学 & 线代"
    assert courses[0]["teacher"] == "张老师"
    assert courses[1]["name"] == "English 3"


def test_find_course_precedence():
    courses = [
        {"courseId": "1", "name": "高等数学进阶"},
        {"courseId": "2", "name": "高等数学"},
    ]
    assert server.find_course(courses, "1")["courseId"] == "1"
    assert server.find_course(courses, "高等数学")["courseId"] == "2"
    assert server.find_course(courses, "进阶")["courseId"] == "1"
    assert server.find_course(courses, "不存在") is None


def test_parse_work_list_unescapes_normalizes_and_sorts():
    items = server.parse_work_list(WORK_LIST_HTML)
    assert len(items) == 3
    assert items[0]["title"] == "第二章习题"
    assert items[0]["status"] == "未交"
    assert "&amp;" not in items[0]["detail_url"]
    assert "classId=200001" in items[0]["detail_url"]
    assert items[1]["detail_url"].startswith("https://mooc1.chaoxing.com/mooc-ans/")
    assert items[1]["deadline"] == "2026-11-01 23:59"
    assert items[2]["detail_url"].startswith("https://mooc1.chaoxing.com/")

    ordered = server.sort_by_due(items, now=dt.datetime(2026, 10, 1, 12, 0))
    # 5h30m (330m) < 2d3h (3060m) < 2026-11-01 (31d+)
    assert [i["workId"] for i in ordered] == ["900003", "900001", "900002"]


def test_parse_work_detail_options_selected_and_js_filter():
    d = server.parse_work_detail(WORK_DETAIL_HTML)
    assert d["title"] == "第二章 习题"
    assert d["meta"]["题量"] == "3"
    assert "知道了" not in d["text"]
    qs = d["questions"]
    assert len(qs) == 3
    # Q1: selected via check_answ class; nested <p>/<div> inside answer_p preserved
    assert qs[0]["answer"] == "B"
    assert len(qs[0]["options"]) == 2
    assert "4" in qs[0]["options"][0]["text"] and "补充说明" in qs[0]["options"][0]["text"]
    assert qs[0]["options"][1]["text"] == "7"
    assert qs[0]["options"][1]["selected"] is True
    # Q2: JS in textarea ignored; options parsed from eidtDiv; NOT leaked as answer!
    assert qs[1]["answer"] == ""
    assert [o["choice"] for o in qs[1]["options"]] == ["A", "B", "C", "D"]
    # Q3: singleQuesId + newZy_TItle + subjective answer in eidtDiv
    assert qs[2]["type"] == "简答题"
    assert qs[2]["answer"] == "迭代求根"


# ------------------------------------------------------------------ persistence & enc
def test_seed_enc_by_url_and_params(tmp_path):
    url = (
        "https://mooc1.chaoxing.com/mooc2/work/list?"
        "courseId=265868174&amp;classId=999&amp;stuenc=sss111&amp;enc=www222"
    )
    out = server.tool_seed_enc({"url": url})
    assert "265868174" in out[0]["text"]
    enc = server.load_enc_map()
    assert enc["265868174"]["stuenc"] == "sss111"
    assert enc["265868174"]["work_enc"] == "www222"

    # Reject missing fields
    with pytest.raises(ValueError):
        server.tool_seed_enc({"course_id": "1", "stuenc": "", "work_enc": "w"})


def test_load_enc_map_survives_corrupt_json(tmp_path):
    (tmp_path / "enc_map.json").write_text("{broken json", encoding="utf-8")
    assert server.load_enc_map() == {}


def test_save_cookies_permissions_and_reload(tmp_path):
    s = server.new_session()
    s.cookies.set("UID", "12345", domain=".chaoxing.com")
    server.save_cookies(s)
    cpath = tmp_path / "cookies.json"
    assert cpath.is_file()
    if os.name == "posix":
        mode = stat.S_IMODE(os.stat(cpath).st_mode)
        assert mode == 0o600
    s2 = server.new_session()
    assert s2.cookies.get("UID") == "12345"


def test_logged_in_short_circuits_without_cookies(monkeypatch):
    def boom(*a, **kw):
        raise AssertionError("network must not be called when cookie jar is empty")

    monkeypatch.setattr(server, "robust", boom)
    s = server.new_session()
    assert server.logged_in(s) is False


# ------------------------------------------------------------------ tools & session retry
def test_homework_all_reports_skipped_and_unsubmitted(monkeypatch):
    server.tool_seed_enc({"course_id": "100001", "stuenc": "s1", "work_enc": "w1"})

    def fake_request(method, url, **kw):
        if url == server.COURSE_LIST_API:
            return SimpleNamespace(status_code=200, text=COURSE_HTML, url=url)
        if url == server.WORK_LIST_API:
            return SimpleNamespace(status_code=200, text=WORK_LIST_HTML, url=url)
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setattr(server, "_request_authed", fake_request)
    res = server.tool_homework_all({})[0]["text"]
    assert "已扫描 1/2 门课" in res
    assert "未交合计: 2" in res
    assert "未配置 enc 已跳过: English 3(100002)" in res
    # Urgent 5h30m appears before 2d3h
    assert res.index("紧急测验") < res.index("第二章习题")


def test_request_authed_relogins_on_passport_redirect(monkeypatch):
    calls = {"login": 0, "req": 0}
    s = server.new_session()
    s.cookies.set("UID", "old", domain=".chaoxing.com")
    monkeypatch.setattr(server, "_session", s)
    monkeypatch.setattr(server, "_session_verified_at", server.time.monotonic())

    def fake_login(sess):
        calls["login"] += 1
        sess.cookies.set("UID", "new", domain=".chaoxing.com")
        return "*******1234", 1

    def fake_robust(sess, method, url, **kw):
        calls["req"] += 1
        if calls["req"] == 1:
            return SimpleNamespace(
                status_code=200,
                text="",
                url="https://passport2.chaoxing.com/login?refer=...",
            )
        return SimpleNamespace(status_code=200, text="ok", url=url)

    monkeypatch.setattr(server, "_do_login", fake_login)
    monkeypatch.setattr(server, "robust", fake_robust)

    resp = server._request_authed("get", "https://mooc1.chaoxing.com/test")
    assert resp.text == "ok"
    assert calls["login"] == 1
    assert calls["req"] == 2


# ------------------------------------------------------------------ MCP JSON-RPC protocol
def test_mcp_initialize_and_tools_list():
    resp = server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
    )
    assert resp["result"]["protocolVersion"] == "2025-03-26"
    assert resp["result"]["serverInfo"]["version"] == server.SERVER_VERSION

    listed = server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in listed["result"]["tools"]}
    assert {
        "xt_login",
        "xt_courses",
        "xt_homework",
        "xt_homework_all",
        "xt_homework_detail",
        "xt_seed_enc",
        "xt_page_text",
    } <= names
    for tool in listed["result"]["tools"]:
        assert "annotations" in tool


def test_mcp_tool_error_sets_is_error_true():
    resp = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "xt_page_text", "arguments": {"url": "https://evil.com/chaoxing.com"}},
        }
    )
    assert resp["result"]["isError"] is True
    assert "refusing" in resp["result"]["content"][0]["text"]


def test_mcp_malformed_requests_and_notifications():
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle({"jsonrpc": "2.0", "method": "unknown/notify"}) is None
    assert server.handle([1, 2, 3])["error"]["code"] == -32600
    assert server.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {}})["error"]["code"] == -32602
    assert server.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nope"}})["error"]["code"] == -32601
    assert server.handle({"jsonrpc": "2.0", "id": 6, "method": "ping"})["result"] == {}


def test_homework_detail_and_homework_status_filter(monkeypatch):
    server.tool_seed_enc({"course_id": "100001", "stuenc": "s1", "work_enc": "w1"})

    def fake_request(method, url, **kw):
        if url == server.COURSE_LIST_API:
            return SimpleNamespace(status_code=200, text=COURSE_HTML, url=url)
        if url == server.WORK_LIST_API:
            return SimpleNamespace(status_code=200, text=WORK_LIST_HTML, url=url)
        if "work/task" in url:
            return SimpleNamespace(status_code=200, text=WORK_DETAIL_HTML, url=url)
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setattr(server, "_request_authed", fake_request)

    hw = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "xt_homework", "arguments": {"course": "高等数学", "status": "未交"}},
        }
    )
    assert hw["result"]["isError"] is False
    txt = hw["result"]["content"][0]["text"]
    assert "2 homework" in txt
    assert "第一章习题" not in txt

    det = server.handle(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "xt_homework_detail",
                "arguments": {"url": "https://mooc1.chaoxing.com/mooc-ans/mooc2/work/task?workId=900001"},
            },
        }
    )
    assert det["result"]["isError"] is False
    dtxt = det["result"]["content"][0]["text"]
    assert "第二章 习题" in dtxt
    assert "B. 7 [已选]" in dtxt
    assert "→ 已作答: B" in dtxt
    assert "→ 未作答" in dtxt


def test_stdio_main_roundtrip(monkeypatch):
    inp = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        + "{bad json\n"
    )
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", inp)
    monkeypatch.setattr(sys, "stdout", out)
    server.main()
    lines = [json.loads(line) for line in out.getvalue().strip().splitlines()]
    assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
    assert lines[1]["error"]["code"] == -32700


# ------------------------------------------------------------------ round-2 hardening regressions
def test_redirect_ssrf_blocked_before_following_hop(monkeypatch):
    visited = []
    s = server.new_session()

    def fake_robust(sess, method, url, **kw):
        assert kw.get("allow_redirects") is False
        visited.append(url)
        return SimpleNamespace(
            status_code=302,
            url=url,
            headers={"Location": "http://127.0.0.1:8080/internal"},
            text="",
        )

    monkeypatch.setattr(server, "robust", fake_robust)
    with pytest.raises(ValueError, match="non-chaoxing"):
        server._request_chaoxing(s, "get", "https://mooc1.chaoxing.com/redirect")
    assert visited == ["https://mooc1.chaoxing.com/redirect"]


def test_redirect_follows_valid_chaoxing_hops_and_downgrades_post(monkeypatch):
    seen = []
    s = server.new_session()

    def fake_robust(sess, method, url, **kw):
        seen.append((method, url, "data" in kw))
        if len(seen) == 1:
            return SimpleNamespace(
                status_code=302,
                url=url,
                headers={"Location": "/mooc2/work/list?ok=1"},
                text="",
            )
        return SimpleNamespace(status_code=200, url=url, headers={}, text="done")

    monkeypatch.setattr(server, "robust", fake_robust)
    resp = server._request_chaoxing(s, "post", "https://mooc1.chaoxing.com/start", data={"a": "1"})
    assert resp.text == "done"
    assert seen == [
        ("post", "https://mooc1.chaoxing.com/start", True),
        ("get", "https://mooc1.chaoxing.com/mooc2/work/list?ok=1", False),
    ]


def test_passport_url_check_ignores_query_string_and_fails_if_retry_still_redirects(monkeypatch):
    assert server.is_passport_url("https://passport2.chaoxing.com/login") is True
    assert (
        server.is_passport_url(
            "https://mooc1.chaoxing.com/mooc2/work/list?refer=https://passport2.chaoxing.com/login"
        )
        is False
    )

    s = server.new_session()
    s.cookies.set("UID", "1", domain=".chaoxing.com")
    monkeypatch.setattr(server, "_session", s)
    monkeypatch.setattr(server, "_session_verified_at", server.time.monotonic())
    monkeypatch.setattr(server, "_do_login", lambda sess: ("****1234", 1))
    monkeypatch.setattr(
        server,
        "robust",
        lambda sess, m, u, **kw: SimpleNamespace(
            status_code=200, url="https://passport2.chaoxing.com/login", headers={}, text=""
        ),
    )
    with pytest.raises(RuntimeError, match="still redirected to passport2"):
        server._request_authed("get", "https://mooc1.chaoxing.com/test")


def test_ensure_session_does_not_skip_verify_on_low_monotonic_clock(monkeypatch):
    s = server.new_session()
    s.cookies.set("UID", "1", domain=".chaoxing.com")
    monkeypatch.setattr(server, "_session", s)
    monkeypatch.setattr(server, "_session_verified_at", None)
    monkeypatch.setattr(server.time, "monotonic", lambda: 45.0)
    probed = {"n": 0}

    def fake_logged_in(sess):
        probed["n"] += 1
        return True

    monkeypatch.setattr(server, "logged_in", fake_logged_in)
    server.ensure_session()
    assert probed["n"] == 1


def test_mcp_protocol_strict_notifications_arguments_and_latest_version():
    # JSON-RPC 2.0: any request without 'id' is a notification -> no response
    assert server.handle({"jsonrpc": "2.0", "method": "ping"}) is None
    assert server.handle({"jsonrpc": "2.0", "method": "tools/list"}) is None

    # Falsy non-dict arguments must return -32602, not coerce to {}
    for bad_args in ([], "", 0, False):
        resp = server.handle(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {"name": "xt_courses", "arguments": bad_args},
            }
        )
        assert resp["error"]["code"] == -32602

    # Unknown future version negotiates to latest supported version
    init_latest = server.handle(
        {"jsonrpc": "2.0", "id": 21, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}}
    )
    assert init_latest["result"]["protocolVersion"] == server.SUPPORTED_PROTOCOL_VERSIONS[0]
    init_0618 = server.handle(
        {"jsonrpc": "2.0", "id": 22, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    )
    assert init_0618["result"]["protocolVersion"] == "2025-06-18"


def test_parse_work_detail_edge_cases_nested_preview_judge_img_and_cy_ul():
    # Nested questionLi + singleQuesId, singleQuesId+Zy_TItle, numeric stems, nested clearfix/eidtDiv,
    # preview without mark_table, 判断题 对/错, formula <img>, legacy ul.Cy_ul
    html = """
    <div class="mark_book">
      <div class="questionLi" data="10">
        <h3 class="mark_name">2024年公式 <img src="//p.ananas.chaoxing.com/eq1.png" alt="E=mc2"></h3>
        <div class="singleQuesId">
          <div class="stem_answer clearfix">
            <div class="clearfix"><span class="num_option check_answ">对</span><div class="answer_p"><p>主干</p><div class="clearfix">补充尾巴</div></div></div>
            <div class="clearfix"><span class="num_option">错</span><div class="answer_p"><img src="https://p.ananas.chaoxing.com/no.png"></div></div>
          </div>
        </div>
      </div>
      <div class="singleQuesId" data="11">
        <span class="newZy_TItle"><span>【单选题】</span></span>
        <div class="Zy_TItle clearfix"><p>1.5倍速播放是否计入进度？</p></div>
        <ul class="Cy_ul">
          <li class="cur">A. 是的</li>
          <li>B. 不是</li>
        </ul>
      </div>
      <div class="questionLi" data="12">
        <h3 class="mark_name">3. 简答</h3>
        <div class="eidtDiv"><div>第一段</div><div>第二段</div></div>
      </div>
    </div>
    """
    qs = server.parse_work_detail(html)["questions"]
    assert len(qs) == 3
    assert qs[0]["stem"].startswith("2024年公式")
    assert "https://p.ananas.chaoxing.com/eq1.png" in qs[0]["stem"]
    assert qs[0]["answer"] == "对"
    assert len(qs[0]["options"]) == 2
    assert "补充尾巴" in qs[0]["options"][0]["text"]
    assert "https://p.ananas.chaoxing.com/no.png" in qs[0]["options"][1]["text"]

    assert qs[1]["type"] == "单选题"
    assert qs[1]["stem"] == "1.5倍速播放是否计入进度？"
    assert qs[1]["answer"] == "A"
    assert [(o["choice"], o["text"], o["selected"]) for o in qs[1]["options"]] == [
        ("A", "是的", True),
        ("B", "不是", False),
    ]

    assert qs[2]["answer"] == "第一段\n第二段" or ("第一段" in qs[2]["answer"] and "第二段" in qs[2]["answer"])


def test_parse_remaining_short_units_and_tool_arg_validation(monkeypatch):
    assert server.parse_remaining_minutes("剩余5小时30分") == 330
    assert server.parse_remaining_minutes("剩余45分") == 45
    assert server.parse_remaining_minutes("剩余1天2时3分") == 1440 + 120 + 3

    monkeypatch.setattr(
        server,
        "_request_authed",
        lambda m, u, **kw: SimpleNamespace(status_code=200, text=WORK_DETAIL_HTML, url=u),
    )
    # raw="false" must NOT coerce via bool("false") == True
    structured = server.tool_homework_detail(
        {"url": "https://mooc1.chaoxing.com/mooc2/work/task?workId=1", "raw": "false"}
    )[0]["text"]
    assert "→ 已作答: B" in structured

    # max_chars must also bound structured output
    bounded = server.tool_homework_detail(
        {"url": "https://mooc1.chaoxing.com/mooc2/work/task?workId=1", "max_chars": 40}
    )[0]["text"]
    assert len(bounded) <= 40

    # max_chars <= 0 or bool rejected; empty course rejected before network
    with pytest.raises(ValueError, match="positive integer"):
        server.tool_page_text({"url": "https://mooc1.chaoxing.com/x", "max_chars": 0})
    with pytest.raises(ValueError, match="positive integer"):
        server.tool_page_text({"url": "https://mooc1.chaoxing.com/x", "max_chars": True})
    with pytest.raises(ValueError, match="course is required"):
        server.tool_homework({"course": ""})

    # Validate control chars & empty @ credentials rejected
    with pytest.raises(ValueError):
        server.validate_chaoxing_url("https://mooc1.chaoxing.com/a\r\nb")
    with pytest.raises(ValueError):
        server.validate_chaoxing_url("https://@mooc1.chaoxing.com/a")

    # Incomplete enc must not be counted as [enc] in xt_courses
    (Path(os.environ["XT_DATA_DIR"]) / "enc_map.json").write_text(
        json.dumps({"100001": {"stuenc": "", "work_enc": "w"}}), encoding="utf-8"
    )
    monkeypatch.setattr(server, "list_courses", lambda: server.parse_courses(COURSE_HTML))
    txt = server.tool_courses({})[0]["text"]
    assert "(0 with cached enc)" in txt
    assert "[enc]" not in txt


# ------------------------------------------------------------------ round-3 hardening regressions
def test_urls_preserve_html5_entity_like_query_params():
    raw = "https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&times=2&para=3&reg=4&not=5&copy=6"
    assert server.normalize_url(raw) == raw
    assert server.validate_chaoxing_url(raw) == raw

    # parse_enc_url must support both HTML-copied &amp; and raw &times=/&reg=/&para= without corruption
    enc_raw = (
        "https://mooc1.chaoxing.com/mooc2/work/list?"
        "courseId=100&times=2&para=3&reg=4&not=5&copy=6&stuenc=s111&enc=w222"
    )
    assert server.parse_enc_url(enc_raw) == ("100", "s111", "w222")
    enc_amp = (
        "https://mooc1.chaoxing.com/mooc2/work/list?"
        "courseId=100&amp;times=2&amp;stuenc=s111&amp;enc=w222"
    )
    assert server.parse_enc_url(enc_amp) == ("100", "s111", "w222")

    # parse_work_list unescapes &amp; at HTML attribute boundary while keeping unescaped &times= intact
    html = """
    <ul>
      <li aria-label="作业A;未交" data="https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&amp;workId=11&amp;times=2&amp;reg=4"></li>
      <li aria-label="作业B;未交" data="https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&workId=12&times=2&para=3&reg=4&not=5&copy=6"></li>
    </ul>
    """
    items = server.parse_work_list(html)
    assert len(items) == 2
    assert items[0]["detail_url"] == "https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&workId=11&times=2&reg=4"
    assert items[1]["detail_url"] == "https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&workId=12&times=2&para=3&reg=4&not=5&copy=6"

    # img src query params must also not be corrupted
    detail = server.parse_work_detail(
        '<div class="questionLi" data="1"><h3 class="mark_name">1. '
        '<img src="https://p.ananas.chaoxing.com/img?a=1&times=2&amp;b=3"></h3></div>'
    )
    assert "https://p.ananas.chaoxing.com/img?a=1&times=2&b=3" in detail["questions"][0]["stem"]


def test_load_account_compact_markdown_pipe_and_empty_cell(tmp_path, monkeypatch):
    acc = tmp_path / "compact.md"
    acc.write_text("|账号（手机号）|13900005678|\n|密码|secret123|\n", encoding="utf-8")
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(acc))
    assert server.load_account() == ("13900005678", "secret123")

    fullwidth = tmp_path / "fw.md"
    fullwidth.write_text("｜手机号｜13900005678｜\n｜密码｜fwPass!｜\n", encoding="utf-8")
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(fullwidth))
    assert server.load_account() == ("13900005678", "fwPass!")

    empty_pwd = tmp_path / "empty.md"
    empty_pwd.write_text("| 账号（手机号） | 13900005678 |\n| 密码 | |\n", encoding="utf-8")
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(empty_pwd))
    with pytest.raises(RuntimeError, match="no account"):
        server.load_account()


def test_parse_work_detail_multi_blank_textareas():
    html = """
    <div class="mark_table"><form>
      <div class="questionLi" data="701" aria-label="题目 1. ">
        <h3 class="mark_name">1. <span class="colorShallow">(填空题)</span><p>三空题</p></h3>
        <div class="stem_answer">
          <textarea id="a1">第一空</textarea>
          <textarea id="a2">第二空</textarea>
          <textarea id="a3">第三空</textarea>
        </div>
      </div>
      <div class="questionLi" data="702" aria-label="题目 2. ">
        <h3 class="mark_name">2. <span class="colorShallow">(填空题)</span><p>首空未答含JS噪声</p></h3>
        <div class="stem_answer">
          <textarea id="b1">var wordNum = "";</textarea>
          <textarea id="b2">0</textarea>
          <textarea id="b3">0</textarea>
        </div>
      </div>
      <div class="questionLi" data="703" aria-label="题目 3. ">
        <h3 class="mark_name">3. <span class="colorShallow">(填空题)</span><p>单空保持原样</p></h3>
        <div class="stem_answer">
          <textarea id="c1">唯一答案</textarea>
        </div>
      </div>
    </form></div>
    """
    qs = server.parse_work_detail(html)["questions"]
    assert len(qs) == 3
    assert qs[0]["answer"] == "第一空 | 第二空 | 第三空"
    assert qs[1]["answer"] == "0 | 0"
    assert qs[2]["answer"] == "唯一答案"


def test_homework_all_does_not_count_failed_courses_as_scanned(monkeypatch):
    server.tool_seed_enc({"course_id": "100001", "stuenc": "s1", "work_enc": "w1"})
    server.tool_seed_enc({"course_id": "100002", "stuenc": "s2", "work_enc": "w2"})

    def fake_request(method, url, **kw):
        if url == server.COURSE_LIST_API:
            return SimpleNamespace(status_code=200, text=COURSE_HTML, url=url)
        if url == server.WORK_LIST_API:
            cid = kw["params"]["courseId"]
            if cid == "100001":
                return SimpleNamespace(status_code=500, text="err", url=url)
            raise RuntimeError("connection reset")
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setattr(server, "_request_authed", fake_request)
    res = server.tool_homework_all({})[0]["text"]
    assert "已扫描 0/2 门课" in res
    assert "没有任何课程配置 enc" not in res
    assert "扫描失败:" in res
    assert "HTTP 500" in res
    assert "connection reset" in res


def test_handle_unknown_method_with_and_without_id():
    resp = server.handle({"jsonrpc": "2.0", "id": 99, "method": "nonexistent/method"})
    assert resp == {
        "jsonrpc": "2.0",
        "id": 99,
        "error": {"code": -32601, "message": "method not found: nonexistent/method"},
    }
    assert server.handle({"jsonrpc": "2.0", "method": "nonexistent/method"}) is None


# ------------------------------------------------------------------ round-4 review regressions
def test_entities_uppercase_hex_and_numeric_amp_in_urls():
    html = (
        '<li aria-label="作业X;未交" '
        'data="https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&#X26;workId=88&#X26;times=2"></li>'
    )
    items = server.parse_work_list(html)
    assert len(items) == 1
    assert items[0]["workId"] == "88"
    assert items[0]["detail_url"] == "https://mooc1.chaoxing.com/mooc2/work/dowork?courseId=1&workId=88&times=2"

    assert server.parse_enc_url(
        "https://mooc1.chaoxing.com/mooc2/work/list?courseId=100&#38;times=2&#x26;stuenc=s1&#X26;enc=w1"
    ) == ("100", "s1", "w1")


def test_load_account_blocks_multiline_capture_and_whitespace_env(tmp_path, monkeypatch):
    # Blank password line must not capture the next line's text as password
    multiline = tmp_path / "multiline.md"
    multiline.write_text("账号: 13900005678\n密码:\n备注：不要泄露\n", encoding="utf-8")
    monkeypatch.setenv("XT_ACCOUNT_FILE", str(multiline))
    with pytest.raises(RuntimeError, match="no account"):
        server.load_account()

    # Whitespace-only XT_PHONE must not be accepted as a valid login username
    monkeypatch.setenv("XT_PHONE", "   ")
    monkeypatch.setenv("XT_PASSWORD", "secret")
    with pytest.raises(RuntimeError, match="no account"):
        server.load_account()


def test_parse_work_detail_textarea_rcdata_math_img_and_cy_ul_word_boundary():
    html = """
    <div class="mark_table"><form>
      <div class="questionLi" data="801">
        <h3 class="mark_name">1. <span class="colorShallow">(简答题)</span><p>空UEditor</p></h3>
        <textarea id="t1">&lt;p&gt;&lt;br/&gt;&lt;/p&gt;</textarea>
      </div>
      <div class="questionLi" data="802">
        <h3 class="mark_name">2. <span class="colorShallow">(简答题)</span><p>富文本与公式图</p></h3>
        <textarea id="t2">&lt;p&gt;第一行&lt;/p&gt;&lt;p&gt;第二行 &lt;img alt="a &amp;gt; b" src="https://p.ananas.chaoxing.com/eq.png?a=1&amp;times=2"&gt;&lt;/p&gt;</textarea>
      </div>
      <div class="questionLi" data="803">
        <h3 class="mark_name">3. <span class="colorShallow">(填空题)</span><p>不等式与泛型</p></h3>
        <textarea id="t3">a &lt; b and c &gt; d</textarea>
        <textarea id="t4">vector&lt;int&gt;</textarea>
      </div>
      <div class="questionLi" data="804">
        <h3 class="mark_name">4. <span class="colorShallow">(单选题)</span><p>词边界防误判</p></h3>
        <ul class="Cy_ul">
          <li class="inactive cursor">A. 未选</li>
          <li class="cur">B. 已选</li>
        </ul>
      </div>
    </form></div>
    """
    qs = server.parse_work_detail(html)["questions"]
    assert len(qs) == 4
    assert qs[0]["answer"] == ""
    assert "第一行" in qs[1]["answer"] and "第二行" in qs[1]["answer"]
    assert "<p>" not in qs[1]["answer"]
    assert "https://p.ananas.chaoxing.com/eq.png?a=1&times=2" in qs[1]["answer"]
    assert qs[2]["answer"] == "a < b and c > d | vector<int>"
    assert qs[3]["options"][0]["selected"] is False
    assert qs[3]["options"][1]["selected"] is True
    assert qs[3]["answer"] == "B"
