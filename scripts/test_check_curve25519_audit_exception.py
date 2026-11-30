import unittest

from check_curve25519_audit_exception import check


def metadata_with_curve_dependents(*dependents):
    registry = "registry+https://github.com/rust-lang/crates.io-index"
    curve = {
        "name": "curve25519-dalek",
        "version": "4.1.3",
        "source": registry,
        "id": "curve25519-dalek@4.1.3",
    }
    packages = [
        {"name": name, "version": version, "source": registry, "id": f"{name}@{version}"}
        for name, version in dependents
    ]
    return {
        "packages": [curve, *packages],
        "resolve": {
            "nodes": [
                {"id": package["id"], "dependencies": [curve["id"]]} for package in packages
            ],
        },
    }


class Curve25519AuditExceptionTest(unittest.TestCase):
    def test_accepts_known_x25519_dependency(self):
        check(metadata_with_curve_dependents(("x25519-dalek", "2.0.1")))

    def test_rejects_additional_dependents(self):
        for dependency in [("ed25519-dalek", "2.2.0"), ("hbbs", "1.1.16")]:
            with self.subTest(dependency=dependency), self.assertRaisesRegex(
                ValueError, "only dependent"
            ):
                check(metadata_with_curve_dependents(("x25519-dalek", "2.0.1"), dependency))

    def test_rejects_changed_x25519_package(self):
        for field, value in [("version", "2.0.2"), ("source", None)]:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "only dependent"):
                metadata = metadata_with_curve_dependents(("x25519-dalek", "2.0.1"))
                metadata["packages"][1][field] = value
                check(metadata)

    def test_rejects_changes_to_curve_packages(self):
        metadata = metadata_with_curve_dependents(("x25519-dalek", "2.0.1"))
        curve, x25519 = metadata["packages"]
        changed_curves = {
            "missing": [],
            "additional": [curve, {**curve, "id": "curve25519-dalek@5.1.0", "version": "5.1.0"}],
            "different source": [{**curve, "source": None}],
        }
        for case, packages in changed_curves.items():
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "Expected only"):
                check({**metadata, "packages": [*packages, x25519]})
