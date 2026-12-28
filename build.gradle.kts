import java.security.MessageDigest
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.shadow)
    application
    jacoco
}

group = "com.jitunicornfx.defender"
version = "0.4.1"

dependencies {
    implementation(platform(libs.ktor.bom))

    implementation(libs.mcp.kotlin.server)
    implementation(libs.clikt)

    // Outbound HTTP to Microsoft Entra ID and the Defender API. OkHttp is the default engine: blocking
    // sockets on its own pool, no NIO self-pipe (which some locked-down EDR hosts refuse).
    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.okhttp)

    // Inbound HTTP for the optional --http (Streamable HTTP / legacy SSE) transport.
    implementation(libs.ktor.server.cio)
    implementation(libs.ktor.server.cors)

    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.core)

    // slf4j-simple logs to stderr, keeping stdout clean for the stdio JSON-RPC channel.
    implementation(libs.slf4j.simple)

    testImplementation(libs.kotest.runner.junit5)
    testImplementation(libs.kotest.assertions.core)
    testImplementation(libs.kotest.property)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.mcp.kotlin.client)
    testImplementation(libs.ktor.client.mock)
    testImplementation(libs.ktor.server.test.host)
}

application {
    mainClass.set("com.jitunicornfx.defender.mcp.MainKt")
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_21
        // Compile against the JDK 21 API, so a newer build JDK cannot let a newer method slip in.
        freeCompilerArgs.add("-Xjdk-release=21")
        javaParameters = true
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

tasks.test {
    useJUnitPlatform()
    // Tests must never reach the real tenant: wipe any DEFENDER_* the developer has exported.
    environment.keys.filter { it.startsWith("DEFENDER_") }.forEach { environment.remove(it) }
    systemProperty("kotest.framework.classpath.scanning.autoscan.disable", "true")
    finalizedBy(tasks.jacocoTestReport)
}

jacoco {
    toolVersion = libs.versions.jacoco.get()
}

tasks.jacocoTestReport {
    dependsOn(tasks.test)
    reports {
        xml.required.set(true)
        html.required.set(true)
        csv.required.set(false)
    }
}

// Coverage gate: `check` fails below these thresholds.
tasks.jacocoTestCoverageVerification {
    dependsOn(tasks.test)
    violationRules {
        rule {
            limit {
                counter = "LINE"
                minimum = "0.90".toBigDecimal()
            }
            limit {
                counter = "BRANCH"
                minimum = "0.80".toBigDecimal()
            }
        }
    }
}

// SERVER_VERSION in McpServerFactory.kt is what the MCP handshake, the update check and the User-Agent
// report. If it drifts from `version`, a release would see its own tag as newer and reinstall itself on
// every start, so this check makes that state unbuildable.
val verifyServerVersion = tasks.register("verifyServerVersion") {
    group = "verification"
    description = "Fails if SERVER_VERSION in McpServerFactory.kt disagrees with the project version."
    val projectVersion = project.version.toString()
    val factory = layout.projectDirectory.file("src/main/kotlin/com/jitunicornfx/defender/mcp/McpServerFactory.kt")
    val marker = layout.buildDirectory.file("verification/server-version-ok.txt")
    inputs.property("version", projectVersion)
    inputs.file(factory)
    outputs.file(marker)
    doLast {
        val declared = Regex("""const\s+val\s+SERVER_VERSION\s*=\s*"([^"]+)""")
            .find(factory.asFile.readText())?.groupValues?.get(1)
            ?: throw GradleException("Could not find `const val SERVER_VERSION = ...` in ${factory.asFile.name}.")
        if (declared != projectVersion) {
            throw GradleException(
                "Server version mismatch: build.gradle.kts declares $projectVersion but ${factory.asFile.name} declares " +
                    "SERVER_VERSION = $declared. Set both to the same value before releasing.",
            )
        }
        marker.get().asFile.apply { parentFile.mkdirs() }.writeText(projectVersion + System.lineSeparator())
    }
}

// The fat JAR redistributes third-party code, so THIRD-PARTY-NOTICES.md must cover everything in it.
val verifyThirdPartyNotices = tasks.register("verifyThirdPartyNotices") {
    group = "verification"
    description = "Fails if a bundled dependency's Maven group is missing from THIRD-PARTY-NOTICES.md."
    val groups = configurations.runtimeClasspath.flatMap { it.incoming.resolutionResult.rootComponent }.map { root ->
        val seen = linkedSetOf<ResolvedComponentResult>()
        val queue = ArrayDeque(listOf(root))
        while (queue.isNotEmpty()) {
            val component = queue.removeFirst()
            if (seen.add(component)) {
                component.dependencies.filterIsInstance<ResolvedDependencyResult>().forEach { queue.add(it.selected) }
            }
        }
        seen.mapNotNull { (it.id as? ModuleComponentIdentifier)?.group }.toSortedSet().toList()
    }
    val notices = layout.projectDirectory.file("THIRD-PARTY-NOTICES.md")
    val marker = layout.buildDirectory.file("verification/third-party-notices-ok.txt")
    inputs.property("groups", groups)
    inputs.file(notices)
    outputs.file(marker)
    doLast {
        val text = notices.asFile.readText()
        val missing = groups.get().filterNot { "`$it`" in text }
        if (missing.isNotEmpty()) throw GradleException("THIRD-PARTY-NOTICES.md does not cover: ${missing.joinToString()}")
        marker.get().asFile.apply { parentFile.mkdirs() }.writeText(groups.get().joinToString("\n"))
    }
}

tasks.check {
    dependsOn(tasks.jacocoTestCoverageVerification, verifyServerVersion, verifyThirdPartyNotices)
}

tasks.jar {
    archiveClassifier.set("thin")
}

tasks.shadowJar {
    // `shadowJar` alone does not run `check`, so the release artifact depends on the version check itself.
    dependsOn(verifyServerVersion)
    archiveBaseName.set("microsoft-defender-mcp")
    archiveClassifier.set("all")
    archiveVersion.set(project.version.toString())
    mergeServiceFiles()
    // Shadow drops duplicate paths before its transformers run, so without this only one JAR's providers survive.
    filesMatching("META-INF/services/**") { duplicatesStrategy = DuplicatesStrategy.INCLUDE }
    from("LICENSE") {
        into("META-INF")
        rename { "LICENSE-microsoft-defender-mcp" }
    }
    from("THIRD-PARTY-NOTICES.md") { into("META-INF") }
    manifest {
        attributes(
            "Enable-Native-Access" to "ALL-UNNAMED",
            // Read by the updater: a downloaded release must report exactly the version it was tagged as.
            "Implementation-Title" to "microsoft-defender-mcp",
            "Implementation-Version" to project.version.toString(),
        )
    }
}

// Installed servers update themselves from a release, so a release artifact is only ever built through `check`.
tasks.register("release") {
    group = "distribution"
    description = "Runs every check, then builds the release JAR and its .sha256 file."
    dependsOn(tasks.check, tasks.shadowJar)
    val jar = tasks.shadowJar.flatMap { it.archiveFile }
    inputs.file(jar)
    outputs.file(jar.map { File(it.asFile.path + ".sha256") })
    doLast {
        val file = jar.get().asFile
        val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }
        File(file.path + ".sha256").writeText("$digest  ${file.name}\n")
    }
}
