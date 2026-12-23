import json

from tools.test_repository_versions import evaluate

from .test_history import git


def test_versions_are_pinned_and_dirty_sources_cannot_pass(tmp_path):
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init", "-q")
    git(upstream, "config", "user.name", "Test")
    git(upstream, "config", "user.email", "test@example.invalid")
    (upstream / "lookup.c").write_text("int f(char *name) { return hash(name); }")
    git(upstream, "add", ".")
    git(upstream, "commit", "-qm", "before")
    old = git(upstream, "rev-parse", "HEAD")
    (upstream / "lookup.c").write_text(
        "int f(char *name) { if (!name) return 0; return hash(name); }"
    )
    git(upstream, "commit", "-qam", "after")
    new = git(upstream, "rev-parse", "HEAD")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps([{"repo": "sample", "url": str(upstream), "refs": [old, new]}])
    )
    data = tmp_path / "data"
    report = evaluate(manifest, data)
    assert [r["commit"] for r in report["versions"]] == [old, new]
    assert [r["leads"] for r in report["versions"]] == [1, 0]
    assert all(r["tested_scope"] == "source_leads" for r in report["versions"])
    (data / "versions/sample" / old / "repos/sample/lookup.c").write_text(
        "int changed;"
    )
    report = evaluate(manifest, data)
    assert [r["status"] for r in report["versions"]] == ["failed", "tested"]
    assert "源码有修改" in report["versions"][0]["error"]
