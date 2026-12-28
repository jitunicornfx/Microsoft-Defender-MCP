package com.jitunicornfx.defender.mcp

import com.jitunicornfx.defender.mcp.tools.CustomIndicatorTools
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.assertions.withClue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

class IndicatorAndHuntingGapsSpec : FunSpec({
    test("Kusto plugins that reach external services are refused") {
        listOf(
            "sql_request", "mysql_request", "postgresql_request", "cosmosdb_sql_request", "azure_digital_twins_query_request",
            "ai_embed_text", "ai_embeddings", "ai_chat_completion", "ai_chat_completion_prompt",
        ).forEach { plugin ->
            withClue(plugin) {
                shouldThrow<IllegalArgumentException> { KqlGuard.validate("evaluate $plugin('x', 'y')") }.message shouldContain "'$plugin'"
            }
        }
    }

    test("US government service domains and shared Microsoft 365 domains are critical, single SharePoint tenants are not") {
        listOf(
            "microsoftonline.us", "login.microsoftonline.us", "graph.microsoft.us", "api-gov.securitycenter.microsoft.us",
            "outlook.office365.us", "sharepoint.com", "cdn.office.net",
        ).forEach { withClue(it) { CustomIndicatorTools.isCriticalDomain(it) shouldBe true } }
        listOf("evil.sharepoint.com", "evil.example", "notmicrosoft.us").forEach {
            withClue(it) { CustomIndicatorTools.isCriticalDomain(it) shouldBe false }
        }
        CustomIndicatorTools.isCriticalUrl("https://login.microsoftonline.us/common/oauth2") shouldBe true
        CustomIndicatorTools.isCriticalUrl("https://evil.sharepoint.com/share/x") shouldBe false
    }
})
