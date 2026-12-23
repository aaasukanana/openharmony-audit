"""The generated source must be the code that the differential runner executes."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from ohos_audit.l4_poc.channel_b.carrier import build_poc_carriers
from ohos_audit.l4_poc.channel_b.differential import check_differential
from ohos_audit.l4_poc.channel_b.variants import VariantPair
from ohos_audit.l4_poc.schema import PoCSource


def test_generated_source_is_built_on_both_revisions(ctx, tmp_path):
    if shutil.which("docker") is None:
        pytest.skip("Docker unavailable")
    if subprocess.run(["docker", "image", "inspect", "ohos-poc:latest"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                      check=False).returncode:
        pytest.skip("PoC image unavailable")
    roots = []
    products = []
    for label, value in (("vulnerable", 1), ("fixed", 2)):
        root = tmp_path / label / "source"
        root.mkdir(parents=True)
        (root / "value.h").write_text(f"#define VALUE {value}\n")
        product = tmp_path / label / "product"
        product.write_text("existing product binary")
        roots.append(str(root))
        products.append(str(product))
    pair = VariantPair(vulnerable_binary=products[0], fixed_binary=products[1],
                       image="ohos-poc:latest", identical_env=True)
    source = PoCSource(finding_id="carrier-proof",
                       files={"poc.c": "#include <stdio.h>\n#include \"/src/value.h\"\nint main(void){printf(\"VALUE=%d\\n\", VALUE);return 0;}\n"},
                       build_script="cc poc.c -o poc\n")
    generated = build_poc_carriers(ctx, source, pair, tuple(roots),
                                   finding_id="carrier-proof", attempt=1)
    outcome = check_differential(ctx, generated)
    assert outcome.differs
    assert "VALUE=1" in outcome.behavior_vulnerable
    assert "VALUE=2" in outcome.behavior_fixed


def test_generated_carrier_rejects_copy_of_product(ctx, tmp_path):
    if shutil.which("docker") is None:
        pytest.skip("Docker unavailable")
    if subprocess.run(["docker", "image", "inspect", "ohos-poc:latest"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                      check=False).returncode:
        pytest.skip("PoC image unavailable")
    roots = []
    products = []
    for label in ("vulnerable", "fixed"):
        root = tmp_path / label / "source"
        root.mkdir(parents=True)
        product = tmp_path / label / "product"
        product.write_text("#!/bin/sh\necho product\n")
        product.chmod(0o755)
        roots.append(str(root))
        products.append(str(product))
    pair = VariantPair(vulnerable_binary=products[0], fixed_binary=products[1],
                       image="ohos-poc:latest", identical_env=True)
    source = PoCSource(finding_id="copy-only", files={"unused.c": "int main(void){return 0;}"},
                       build_script="cp \"$TARGET_BINARY\" poc\n")
    from ohos_audit.core import BuildError
    with pytest.raises(BuildError, match="only a copy"):
        build_poc_carriers(ctx, source, pair, tuple(roots),
                           finding_id="copy-only", attempt=1)
