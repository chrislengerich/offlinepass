pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // mavenLocal carries the locally-built Bouncy Castle (RFC 9980 PQ
        // support is only in bcgit/bc-java main, not yet on Maven Central) —
        // build it with scripts/build-bc.sh. Kept FIRST so the pinned local
        // artifact always wins.
        mavenLocal()
        google()
        mavenCentral()
    }
}
rootProject.name = "offlinepass-android"
include(":app")
include(":autofilltest")
