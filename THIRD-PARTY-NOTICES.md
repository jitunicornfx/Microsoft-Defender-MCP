# Third-party notices

The release JAR (`microsoft-defender-mcp-<version>-all.jar`) contains the libraries below. The build fails if a
bundled library's Maven group is missing from this list (`verifyThirdPartyNotices`).

## Apache License, Version 2.0

The full text is in `META-INF/LICENSE` inside the JAR, and at <https://www.apache.org/licenses/LICENSE-2.0>.

| Maven group | Project |
|---|---|
| `com.charleskorn.kaml` | <https://github.com/charleskorn/kaml> |
| `com.github.ajalt.clikt` | <https://github.com/ajalt/clikt> |
| `com.github.ajalt.mordant` | <https://github.com/ajalt/mordant> |
| `com.squareup.okhttp3` | <https://github.com/lysine-dev/okhttp> |
| `com.squareup.okio` | <https://github.com/lysine-dev/okio> |
| `com.typesafe` | <https://github.com/lightbend/config> |
| `io.github.oshai` | <https://github.com/oshai/kotlin-logging> |
| `io.ktor` | <https://github.com/ktorio/ktor> |
| `io.modelcontextprotocol` | <https://github.com/modelcontextprotocol/kotlin-sdk> (moving from MIT to Apache-2.0; parts remain under MIT, below) |
| `it.krzeminski` | <https://github.com/krzema12/snakeyaml-engine-kmp> |
| `net.java.dev.jna` | <https://github.com/java-native-access/jna> (dual-licensed LGPL-2.1-or-later or Apache-2.0; used under Apache-2.0) |
| `net.thauvin.erik.urlencoder` | <https://github.com/ethauvin/urlencoder> |
| `org.jetbrains` | <https://github.com/JetBrains/java-annotations> |
| `org.jetbrains.kotlin` | <https://github.com/JetBrains/kotlin> |
| `org.jetbrains.kotlinx` | <https://github.com/Kotlin> (collections.immutable, coroutines, datetime, io, serialization) |

## MIT License

| Maven group | Project | Copyright |
|---|---|---|
| `com.github.ajalt.colormath` | <https://github.com/ajalt/colormath> | Copyright 2021 AJ Alt |
| `io.modelcontextprotocol` | <https://github.com/modelcontextprotocol/kotlin-sdk> (parts not yet relicensed) | The MCP project contributors |
| `org.slf4j` | <https://www.slf4j.org> | Copyright (c) 2004-2022 QOS.ch Sarl (Switzerland) |

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
