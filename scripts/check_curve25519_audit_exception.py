import json
import sys


def check(metadata):
    registry = "registry+https://github.com/rust-lang/crates.io-index"
    curve_packages = [
        package for package in metadata["packages"] if package["name"] == "curve25519-dalek"
    ]
    if [(package["version"], package["source"]) for package in curve_packages] != [
        ("4.1.3", registry)
    ]:
        raise ValueError("Expected only crates.io curve25519-dalek 4.1.3")

    curve_id = curve_packages[0]["id"]
    parents = {
        node["id"]
        for node in metadata["resolve"]["nodes"]
        if curve_id in node["dependencies"]
    }
    x25519_ids = {
        package["id"]
        for package in metadata["packages"]
        if (package["name"], package["version"], package["source"])
        == ("x25519-dalek", "2.0.1", registry)
    }
    if len(x25519_ids) != 1 or parents != x25519_ids:
        raise ValueError(
            "Expected crates.io x25519-dalek 2.0.1 to be the only dependent of "
            f"curve25519-dalek 4.1.3. Found {', '.join(sorted(parents)) or 'none'}."
        )


if __name__ == "__main__":
    try:
        check(json.load(sys.stdin))
    except ValueError as error:
        sys.exit(f"Review the RUSTSEC-2026-0620 exception in .cargo/audit.toml. {error}")
