# Copyright (C) 2026 Anthony Harrison
# SPDX-License-Identifier: Apache-2.0

from unittest import mock

from sbom4rust.scanner import CargoScanner

CARGO_LOCK = """version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = [
 "foo 0.1.0",
 "foo 0.1.0 (git+https://github.com/example/foo)",
]

[[package]]
name = "foo"
version = "0.1.0"

[[package]]
name = "foo"
version = "0.1.0"
source = "git+https://github.com/example/foo#ea545ce5a8841e52fff6e263c473cb9a8f49e955"
"""


def test_dependency_with_source_suffix(tmp_path):
    (tmp_path / "Cargo.lock").write_text(CARGO_LOCK)
    scanner = CargoScanner(False, application="app")
    with mock.patch.object(scanner, "package_metadata") as metadata:
        metadata.get_latest_release_time.return_value = None
        metadata.get_checksum.return_value = (None, None)
        metadata.get_originator.return_value = None
        metadata.get_description.return_value = None
        metadata.get_license.return_value = None
        metadata.get_homepage.return_value = None
        metadata.get_downloadlocation.return_value = None
        scanner.set_dependency_file(str(tmp_path))
        scanner.process_dependency()

    assert list(scanner.get_packages()) == [("app", "0.1.0"), ("foo", "0.1.0")]
    assert ["app", "foo", "0.1.0", "UNKNOWN", "NOASSERTION"] in scanner.get_record()
