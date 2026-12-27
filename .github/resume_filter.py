#!/usr/bin/env python3
"""Filter sing-box build matrices by skipping targets already present in a previous workflow run."""

import json
import os
import subprocess
import sys


BUILD_MATRIX = [
    {"os": "linux", "arch": "amd64", "variant": "purego", "naive": True},
    {"os": "linux", "arch": "amd64", "variant": "glibc", "naive": True},
    {"os": "linux", "arch": "amd64", "variant": "musl", "naive": True, "debian": "amd64", "rpm": "x86_64", "pacman": "x86_64", "alpine": "x86_64", "openwrt": "x86_64"},

    {"os": "linux", "arch": "arm64", "variant": "purego", "naive": True},
    {"os": "linux", "arch": "arm64", "variant": "glibc", "naive": True},
    {"os": "linux", "arch": "arm64", "variant": "musl", "naive": True, "debian": "arm64", "rpm": "aarch64", "pacman": "aarch64", "alpine": "aarch64", "openwrt": "aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76 aarch64_generic"},

    {"os": "linux", "arch": "386", "go386": "sse2"},
    {"os": "linux", "arch": "386", "variant": "glibc", "naive": True, "go386": "sse2"},
    {"os": "linux", "arch": "386", "variant": "musl", "naive": True, "go386": "sse2", "debian": "i386", "rpm": "i386", "alpine": "x86", "openwrt": "i386_pentium4"},

    {"os": "linux", "arch": "arm", "goarm": "7"},
    {"os": "linux", "arch": "arm", "variant": "glibc", "naive": True, "goarm": "7"},
    {"os": "linux", "arch": "arm", "variant": "musl", "naive": True, "goarm": "7", "debian": "armhf", "rpm": "armv7hl", "pacman": "armv7h", "alpine": "armv7", "openwrt": "arm_cortex-a5_vfpv4 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a8_vfpv3 arm_cortex-a9_neon arm_cortex-a9_vfpv3-d16 arm_cortex-a15_neon-vfpv4"},

    {"os": "linux", "arch": "mipsle", "gomips": "hardfloat", "naive": True, "variant": "glibc"},
    {"os": "linux", "arch": "mipsle", "gomips": "softfloat", "naive": True, "variant": "musl", "debian": "mipsel", "rpm": "mipsel", "openwrt": "mipsel_24kc mipsel_74kc mipsel_mips32"},
    {"os": "linux", "arch": "mips64le", "gomips": "hardfloat", "naive": True, "variant": "glibc", "debian": "mips64el", "rpm": "mips64el"},
    {"os": "linux", "arch": "riscv64", "naive": True, "variant": "glibc"},
    {"os": "linux", "arch": "riscv64", "naive": True, "variant": "musl", "debian": "riscv64", "rpm": "riscv64", "alpine": "riscv64", "openwrt": "riscv64_generic"},
    {"os": "linux", "arch": "loong64", "naive": True, "variant": "glibc"},
    {"os": "linux", "arch": "loong64", "naive": True, "variant": "musl", "debian": "loongarch64", "rpm": "loongarch64", "alpine": "loongarch64", "openwrt": "loongarch64_generic"},

    {"os": "linux", "arch": "386", "go386": "softfloat", "openwrt": "i386_pentium-mmx"},
    {"os": "linux", "arch": "arm", "goarm": "5", "openwrt": "arm_arm926ej-s arm_cortex-a7 arm_cortex-a9 arm_fa526 arm_xscale"},
    {"os": "linux", "arch": "arm", "goarm": "6", "debian": "armel", "rpm": "armv6hl", "openwrt": "arm_arm1176jzf-s_vfp"},
    {"os": "linux", "arch": "mips", "gomips": "softfloat", "openwrt": "mips_24kc mips_4kec mips_mips32"},
    {"os": "linux", "arch": "mipsle", "gomips": "hardfloat", "openwrt": "mipsel_24kc_24kf"},
    {"os": "linux", "arch": "mipsle", "gomips": "softfloat"},
    {"os": "linux", "arch": "mips64", "gomips": "softfloat", "openwrt": "mips64_mips64r2 mips64_octeonplus"},
    {"os": "linux", "arch": "mips64le", "gomips": "hardfloat"},
    {"os": "linux", "arch": "mips64le", "gomips": "softfloat", "openwrt": "mips64el_mips64r2"},
    {"os": "linux", "arch": "s390x", "debian": "s390x", "rpm": "s390x"},
    {"os": "linux", "arch": "ppc64le", "debian": "ppc64el", "rpm": "ppc64le"},
    {"os": "linux", "arch": "riscv64"},
    {"os": "linux", "arch": "loong64"},

    {"os": "windows", "arch": "amd64", "legacy_win7": True, "legacy_name": "windows-7"},
    {"os": "windows", "arch": "386", "legacy_win7": True, "legacy_name": "windows-7"},

    {"os": "android", "arch": "arm64", "ndk": "aarch64-linux-android23"},
    {"os": "android", "arch": "arm", "ndk": "armv7a-linux-androideabi23"},
    {"os": "android", "arch": "amd64", "ndk": "x86_64-linux-android23"},
    {"os": "android", "arch": "386", "ndk": "i686-linux-android23"},
]

DARWIN_MATRIX = [
    {"arch": "amd64"},
    {"arch": "arm64"},
    {"arch": "amd64", "legacy_osx": True, "legacy_name": "macos-10.13"},
]

WINDOWS_MATRIX = [
    {"arch": "amd64", "naive": True},
    {"arch": "386"},
    {"arch": "arm64", "naive": True},
]

ANDROID_LIB_ARCHES = ["386", "amd64", "arm", "arm64"]

ANDROID_MATRIX = [
    {"variant": "other", "task": ":app:assembleOtherRelease", "output": "app/build/outputs/apk/other/release/*.apk"},
    {"variant": "other-legacy", "task": ":app:assembleOtherLegacyRelease", "output": "app/build/outputs/apk/otherLegacy/release/*.apk"},
]

WINDOWS_CLIENT_ARCHES = ["x64", "arm64"]

LINUX_CLIENT_MATRIX = [
    {"desktop_arch": "x64", "go_arch": "amd64", "rust_target": "x86_64-unknown-linux-gnu"},
    {"desktop_arch": "arm64", "go_arch": "arm64", "rust_target": "aarch64-unknown-linux-gnu"},
]


def build_artifact_name(item: dict) -> str:
    name = f"binary-{item['os']}_{item['arch']}"
    if item.get("goarm"):
        name += f"v{item['goarm']}"
    if item.get("go386"):
        name += f"_{item['go386']}"
    if item.get("gomips"):
        name += f"_{item['gomips']}"
    if item.get("legacy_name"):
        name += f"-legacy-{item['legacy_name']}"
    if item.get("variant"):
        name += f"-{item['variant']}"
    return name


def darwin_artifact_name(item: dict) -> str:
    name = f"binary-darwin_{item['arch']}"
    if item.get("legacy_name"):
        name += f"-legacy-{item['legacy_name']}"
    return name


def load_existing_artifacts() -> set[str]:
    override = os.environ.get("EXISTING_ARTIFACTS_JSON", "").strip()
    if override:
        return set(json.loads(override))
    raw_ids = os.environ.get("RESUME_RUN_ID", "").strip()
    if not raw_ids:
        return set()
    repo = os.environ["GITHUB_REPOSITORY"]
    names: set[str] = set()
    for run_id in [x.strip() for x in raw_ids.split(",") if x.strip()]:
        out = subprocess.check_output(
            [
                "gh", "api", "--paginate", f"repos/{repo}/actions/runs/{run_id}/artifacts",
                "--jq", ".artifacts[] | select(.expired == false) | .name",
            ],
            text=True,
        )
        for line in out.splitlines():
            if line.strip():
                names.add(line.strip())
    return names


def main() -> None:
    done = load_existing_artifacts()
    build_input = os.environ.get("INPUT_BUILD", "All")
    event_name = os.environ.get("GITHUB_EVENT_NAME", "workflow_dispatch")

    pending_build = [m for m in BUILD_MATRIX if build_artifact_name(m) not in done]
    pending_darwin = [] if build_input == "Non-Apple" else [m for m in DARWIN_MATRIX if darwin_artifact_name(m) not in done]
    pending_windows = [m for m in WINDOWS_MATRIX if f"binary-windows_{m['arch']}" not in done]
    pending_android_lib = [a for a in ANDROID_LIB_ARCHES if f"libbox-android-{a}" not in done]
    pending_android = [m for m in ANDROID_MATRIX if f"binary-android-apks-{m['variant']}" not in done]
    pending_win_client = [a for a in WINDOWS_CLIENT_ARCHES if f"binary-windows-client-{a}" not in done]
    pending_linux_client = [m for m in LINUX_CLIENT_MATRIX if f"binary-linux-client-{m['desktop_arch']}" not in done]

    want_ios = build_input != "Non-Apple" and (event_name != "workflow_dispatch" or build_input in ("All", "Apple", "Apple-release", "iOS", "iOS-jailbreak"))
    want_tvos = build_input != "Non-Apple" and event_name == "workflow_dispatch" and build_input in ("All", "Apple", "tvOS")
    want_macos = build_input != "Non-Apple" and (event_name != "workflow_dispatch" or build_input in ("All", "Apple", "Apple-release", "macOS", "macOS-standalone"))
    apple_lib_candidates = [
        {"platform": "ios", "target": "ios/arm64", "build": want_ios},
        {"platform": "tvos", "target": "tvos/arm64", "build": want_tvos},
        {"platform": "macos", "target": "macos", "build": want_macos},
    ]
    pending_apple_lib = [
        m for m in apple_lib_candidates if m["build"] and f"libbox-apple-{m['platform']}" not in done
    ]

    need_apple_standalone = build_input != "Non-Apple" and "binary-apple-standalone-all" not in done
    need_apple_jailbreak = build_input != "Non-Apple" and "binary-apple-jailbreak" not in done

    outputs = {
        "build_matrix": json.dumps(pending_build, separators=(",", ":")),
        "has_build": "true" if pending_build else "false",
        "darwin_matrix": json.dumps(pending_darwin, separators=(",", ":")),
        "has_darwin": "true" if pending_darwin else "false",
        "windows_matrix": json.dumps(pending_windows, separators=(",", ":")),
        "has_windows": "true" if pending_windows else "false",
        "android_lib_arches": " ".join(ANDROID_LIB_ARCHES),
        "android_lib_matrix": json.dumps(pending_android_lib, separators=(",", ":")),
        "has_android_lib": "true" if pending_android_lib else "false",
        "android_matrix": json.dumps(pending_android, separators=(",", ":")),
        "has_android": "true" if pending_android else "false",
        "windows_client_matrix": json.dumps(pending_win_client, separators=(",", ":")),
        "has_windows_client": "true" if pending_win_client else "false",
        "linux_client_matrix": json.dumps(pending_linux_client, separators=(",", ":")),
        "has_linux_client": "true" if pending_linux_client else "false",
        "apple_lib_matrix": json.dumps(pending_apple_lib, separators=(",", ":")),
        "has_apple_lib": "true" if pending_apple_lib else "false",
        "need_apple_standalone": "true" if need_apple_standalone else "false",
        "need_apple_jailbreak": "true" if need_apple_jailbreak else "false",
    }

    summary = (
        f"resume existing={len(done)} | "
        f"pending: build={len(pending_build)}/38 darwin={len(pending_darwin)}/3 "
        f"windows={len(pending_windows)}/3 android_lib={len(pending_android_lib)}/4 "
        f"android={len(pending_android)}/2 win_client={len(pending_win_client)}/2 "
        f"linux_client={len(pending_linux_client)}/2 apple_lib={len(pending_apple_lib)}/3 "
        f"jailbreak={need_apple_jailbreak}"
    )
    print(summary, file=sys.stderr)

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")
    else:
        print(json.dumps(outputs, indent=2))


if __name__ == "__main__":
    main()
