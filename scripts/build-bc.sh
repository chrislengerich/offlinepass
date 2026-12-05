#!/usr/bin/env bash
#
# Build Bouncy Castle (bccore/bcutil/bcprov/bcpg, jdk18on) from the PINNED
# upstream SHA into the local Maven repository (~/.m2/repository).
#
# WHY: the RFC 9980 support (the PQ OpenPGP layer: the ML-KEM768+X25519 and
# ML-KEM1024+X448 composite KEMs, the ML-DSA composites, the AEAD SEIPD v2)
# is only on bcgit/bc-java main since 2026-10-29 and has NOT shipped to
# Maven Central yet (1.87 is the latest release there). Until it does, the
# Android build consumes the locally-built org.bouncycastle:*-jdk18on:1.88-SNAPSHOT
# from mavenLocal (android/settings.gradle.kts lists mavenLocal() for exactly
# this). The SHA pin + this inspectable script = the supply-chain story: every
# byte of the app's crypto library comes from source you can read, and the
# diff vs the pinned upstream is the patch below, nothing else.
#
# Upstream patches applied here (tooling/network only — no crypto source
# changes):
#   1. settings.gradle: pluginManagement gains mavenCentral() FIRST — the
#      bnd (OSGi) plugin publishes its marker+impl to Maven Central, while
#      the Gradle Plugin Portal's artifact host (plugins-artifacts.gradle.org)
#      is unreachable from some networks.
#   2. build.gradle: the error-prone and nohttp plugins excised (Portal-only,
#      unreachable; compile config untouched otherwise).
#
# Re-run any time: the clone + patches are idempotent; the build skips work
# Gradle already has cached. Override the checkout with BC_BUILD_DIR=<path>.
#
set -euo pipefail

BC_SHA="118a29d930da975e9c7e72126dfbd92c10fdd26f"   # bc-java main, 2026-12-04 (RFC 9980 high-level stack)
BC_REPO="${BC_REPO:-https://github.com/bcgit/bc-java.git}"
BC_DIR="${BC_BUILD_DIR:-/tmp/opencode/bc-java-build}"

die() { echo "build-bc: $*" >&2; exit 1; }

# -- 1. The pinned checkout ---------------------------------------------------

if [ -d "$BC_DIR/.git" ]; then
    actual="$(git -C "$BC_DIR" rev-parse HEAD)"
    [ "$actual" = "$BC_SHA" ] || die "checkout at $actual != pinned $BC_SHA (rm -rf $BC_DIR to re-clone)"
else
    mkdir -p "$(dirname "$BC_DIR")"
    git init -q "$BC_DIR"
    git -C "$BC_DIR" remote add origin "$BC_REPO"
    git -C "$BC_DIR" fetch -q --depth 1 origin "$BC_SHA" || die "fetch of the pinned SHA failed"
    git -C "$BC_DIR" checkout -q FETCH_HEAD
    actual="$(git -C "$BC_DIR" rev-parse HEAD)"
    [ "$actual" = "$BC_SHA" ] || die "SHA mismatch: $actual != $BC_SHA"
fi
echo "build-bc: bc-java at the pinned SHA $BC_SHA"

# -- 2. The patches (idempotent, anchor-asserted) -----------------------------

python3 - "$BC_DIR" <<'PYEOF'
import sys, os

bc = sys.argv[1]

def patch(path, fn):
    p = os.path.join(bc, path)
    src = open(p).read()
    out = fn(src)
    if out is None:            # already patched / anchor drifted
        return
    open(p, 'w').write(out)
    print(f"build-bc: patched {path}")

def settings_patch(src):
    if 'pluginManagement' in src:
        if "mavenCentral()" in src.split('pluginManagement')[1][:400]:
            return None        # already patched
        raise SystemExit("build-bc: settings.gradle anchor drifted — patch by hand")
    new = '''pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}
'''
    return new + src

def root_patch(src):
    if 'net.ltgt.errorprone' not in src and 'io.spring.nohttp' not in src:
        return None            # already patched
    # drop the two Portal-only plugin declarations
    src = '\n'.join(l for l in src.split('\n')
                    if 'id "io.spring.nohttp"' not in l and 'id "net.ltgt.errorprone"' not in l)
    # drop their apply lines
    src = src.replace("apply plugin: 'io.spring.nohttp'\n", '')
    src = src.replace("    apply plugin: 'net.ltgt.errorprone'\n", '')
    # cut the errorprone options block: from 'options.errorprone {' through the
    # test-disable if-block's closing brace
    start = src.index('        options.errorprone {')
    anchor = '        // Only run Error Prone over main sources'
    ifend = src.index(anchor)
    ifclose = src.index('        }', src.index('options.errorprone.enabled = false', ifend))
    src = src[:start] + src[ifclose + len('        }') + 1:]
    # drop the errorprone dependency line
    import re
    src, n = re.subn(r'\s*errorprone "com\.google\.errorprone:error_prone_core:[\d.]+"', '', src)
    assert n == 1, "errorprone dep line not found"
    # drop the nohttp { ... } block
    ns = src.index('    nohttp {')
    ne = src.index('    }', ns) + len('    }')
    src = src[:ns] + src[ne:]
    # mavenCentral() first in the buildscript repositories (bnd resolves there)
    old = '''buildscript {
    repositories {
        maven {
            url = "https://plugins.gradle.org/m2/"
        }
    }
'''
    assert old in src, "buildscript repos anchor drifted"
    src = src.replace(old, '''buildscript {
    repositories {
        mavenCentral()
        maven {
            url = "https://plugins.gradle.org/m2/"
        }
    }
''')
    return src

def mr_overlay_patch(path, is_core):
    """Empty the JDK 23/25 MR-jar overlay sourceSets and drop their jar
    entries. The overlays are perf/behavior tweaks for newer desktop JDKs;
    Android dexes the BASE classes only (META-INF/versions is ignored), and
    this box (and most CI) has no JDK 23/25 to compile them with."""
    def fn(src):
        if 'srcDirs = []' in src:
            return None            # already patched
        if is_core:
            old = "srcDirs = ['src/main/jdk23']"
        else:
            old = "srcDirs = ['../core/src/main/jdk23']"
        assert old in src, f"{path}: jdk23 srcDirs anchor drifted"
        src = src.replace(old, "srcDirs = []")
        if not is_core:
            old25 = "srcDirs = ['src/main/jdk25']"
            assert old25 in src, f"{path}: jdk25 srcDirs anchor drifted"
            src = src.replace(old25, "srcDirs = []")
        for ver in ([23] if is_core else [23, 25]):
            blk = f"""    into('META-INF/versions/{ver}') {{
        from sourceSets.java{ver}.output
    }}
"""
            assert blk in src, f"{path}: versions/{ver} jar block anchor drifted"
            src = src.replace(blk, '')
        return src
    return fn

patch('core/build.gradle', mr_overlay_patch('core/build.gradle', is_core=True))
patch('prov/build.gradle', mr_overlay_patch('prov/build.gradle', is_core=False))
patch('settings.gradle', settings_patch)
patch('build.gradle', root_patch)
PYEOF

# -- 3. Build + publish to the local Maven repository -------------------------

cd "$BC_DIR"
./gradlew :core:publishToMavenLocal :util:publishToMavenLocal \
          :prov:publishToMavenLocal :pg:publishToMavenLocal \
          --console=plain -q "$@"

M2="${HOME}/.m2/repository/org/bouncycastle"
echo "build-bc: published to mavenLocal:"
for a in bccore bcutil bcprov bcpg; do
    ls "$M2/$a-jdk18on/"*/*.jar 2>/dev/null | grep -v sources | grep -v javadoc || true
done
echo "build-bc: done — android/app/build.gradle.kts consumes org.bouncycastle:{bcprov,bcpg}-jdk18on:1.88-SNAPSHOT"
