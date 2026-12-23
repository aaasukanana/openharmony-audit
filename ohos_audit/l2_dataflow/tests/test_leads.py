from pathlib import Path

from ohos_audit.core import Finding
from ohos_audit.l2_dataflow.leads import scan_file, scan_sources
from ohos_audit.l7_report.report import _leads_markdown


def test_null_guard_pair_does_not_use_cve_names():
    old = "int lookup(const char *name) { return hash(name); }"
    fixed = "int lookup(const char *name) { if (name == NULL) return 0; return hash(name); }"
    before = scan_file("sample", "lookup.c", old)
    after = scan_file("sample", "lookup.c", fixed)
    assert [h.mechanism for h in before] == ["nullable-pointer-use"]
    assert after == []
    assert before[0].location.func == "lookup"


def test_comments_and_strings_do_not_create_leads():
    assert scan_file("r", "x.c", "// int f(char *p) { return hash(p); }") == []
    assert (
        scan_file(
            "r", "x.c", 'int f() { const char *s = "SendRequest(data)"; return 0; }'
        )
        == []
    )


def test_token_pair_is_separate_from_findings():
    source = "int OnRemoteRequest(MessageParcel &p) { return p.ReadInt32(); }"
    leads = scan_file("r", "stub.cpp", source)
    assert any(h.mechanism == "ipc-interface-token" for h in leads)
    assert all(not isinstance(h, Finding) for h in leads)
    fixed = source.replace(
        "return p.ReadInt32();", "p.ReadInterfaceToken(); return p.ReadInt32();"
    )
    assert not any(
        h.mechanism == "ipc-interface-token" for h in scan_file("r", "stub.cpp", fixed)
    )


def test_scan_limits_and_missing_sources_are_visible(tmp_path: Path):
    (tmp_path / "a.cpp").write_text(
        "int a(char *p) { return hash(p); }\nint b(char *q) { return hash(q); }"
    )
    report = scan_sources("r", tmp_path, limit=1)
    assert len(report.items) == 1 and report.truncated
    assert report.files_scanned == 1
    assert scan_sources("r", tmp_path / "absent").issues
    assert not scan_sources("r", tmp_path, limit=0).items


def test_report_labels_leads_as_unverified(tmp_path: Path):
    (tmp_path / "a.cpp").write_text("int a(char *p) { return hash(p); }")
    report = scan_sources("r", tmp_path)
    rendered = "\n".join(_leads_markdown(report))
    assert "不计入漏洞、CVE 命中或已验证 PoC 数量" in rendered
    assert "nullable-pointer-use" in rendered


def test_recursion_budget_tracks_each_build_configuration(tmp_path: Path):
    (tmp_path / "parser.h").write_text(
        "#ifndef JSON_NESTING_LIMIT\n#define JSON_NESTING_LIMIT 1000\n#endif\n"
    )
    build = tmp_path / "BUILD.gn"
    build.write_text('sources = [ "parser.c" ]\n')
    old = scan_sources("r", tmp_path)
    assert any(h.mechanism == "build-recursion-budget" for h in old.items)
    build.write_text('defines = [ "JSON_NESTING_LIMIT=(128)" ]\n')
    assert not scan_sources("r", tmp_path).items
    build.write_text('# defines = [ "JSON_NESTING_LIMIT=128" ]\n')
    assert scan_sources("r", tmp_path).items
    build.write_text('/* defines = [ "JSON_NESTING_LIMIT=128" ] */')
    assert scan_sources("r", tmp_path).items
    build.write_text(
        'if (lite) { defines = [ "JSON_NESTING_LIMIT=128" ] } else { defines = [ "JSON_NESTING_LIMIT=1000" ] }'
    )
    assert scan_sources("r", tmp_path).items


def test_build_override_does_not_suppress_other_target(tmp_path: Path):
    (tmp_path / "parser.h").write_text("#define JSON_NESTING_LIMIT 1000\n")
    (tmp_path / "BUILD.gn").write_text('defines = [ "JSON_NESTING_LIMIT=128" ]')
    (tmp_path / "CMakeLists.txt").write_text("add_library(parser parser.c)")
    leads = scan_sources("r", tmp_path).items
    assert [h.location.file for h in leads] == ["CMakeLists.txt"]


def test_nothrow_allocation_lead_requires_unguarded_use():
    old = (
        "int make() { Widget *item = new (std::nothrow) Widget(); "
        "return item->Start(); }"
    )
    fixed = (
        "int make() { Widget *item = new (std::nothrow) Widget(); "
        "if (item == nullptr) return -1; return item->Start(); }"
    )
    before = scan_file("sample", "widget.cpp", old)
    after = scan_file("sample", "widget.cpp", fixed)
    assert any(h.mechanism == "nothrow-allocation-use" for h in before)
    assert not any(h.mechanism == "nothrow-allocation-use" for h in after)
    assert all(not isinstance(h, Finding) for h in before)


def test_targeted_cwe_patterns_separate_vulnerable_and_fixed():
    vulnerable = (
        "void Service::AddObserver(int userId, int observer) { "
        "observerMap.find(userId); observers->insert(observer); } "
        "void Stub::GetReqPermissionsInner(Parcel& data) { "
        "auto id = data.ReadUint32(); GetReqPermissions(id); }"
    )
    fixed = (
        "void Service::AddObserver(int userId, int observer) { "
        "observerMap.find(userId); if (GetAllObserversSize(userId, GetCallingPid()) >= MAX_OBSERVER_COUNT) return; "
        "observers->insert(observer); } "
        "void Stub::GetReqPermissionsInner(Parcel& data) { "
        "auto caller = GetCallingTokenID(); if (!VerifyAccessToken(caller)) return; "
        "auto id = data.ReadUint32(); GetReqPermissions(id); }"
    )
    kinds = {"observer-registration-quota", "permission-request-caller"}
    assert {x.mechanism for x in scan_file("r", "service.cpp", vulnerable)} & kinds == kinds
    assert not ({x.mechanism for x in scan_file("r", "service.cpp", fixed)} & kinds)

def test_caller_identity_read_alone_is_not_authorization():
    source = (
        "void Stub::GetReqPermissionsInner(Parcel& data) { "
        "auto caller = GetCallingTokenID(); (void)caller; "
        "auto id = data.ReadUint32(); GetReqPermissions(id); }"
    )
    assert any(x.mechanism == "permission-request-caller"
               for x in scan_file("r", "stub.cpp", source))


def test_targeted_lead_can_enter_l3_as_incomplete_path():
    from ohos_audit.l2_dataflow.leads import targeted_findings
    from ohos_audit.core import HeuristicLeads
    source = "void Stub::GetReqPermissionsInner(Parcel& data) { auto id = data.ReadUint32(); GetReqPermissions(id); }"
    report = HeuristicLeads(items=scan_file("r", "stub.cpp", source))
    findings = targeted_findings(report)
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-281" and findings[0].tier == "lexical"
    assert not findings[0].path_complete
