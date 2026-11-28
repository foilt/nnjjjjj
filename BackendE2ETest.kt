import ai.sourcewise.core.model.*
import ai.sourcewise.core.network.*
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64
import java.util.UUID

/** Drives the real backend with the Android app's own client classes (Retrofit + kotlinx.serialization). */
class BackendE2ETest {
    private val base = System.getenv("SW_BASE_URL")!!
    private fun client(token: String? = "e2e-token") = SourceWiseClient(
        configProvider = { BackendConfig(baseUrl = base, demoMode = false, apiToken = token) },
        clientVersion = "android-0.2.0",
    )
    private fun png(): ImagePayload {
        val bytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) + ByteArray(600)
        return ImagePayload("image/png", Base64.getEncoder().encodeToString(bytes), 720, 1600)
    }

    @Test fun healthAndRemoteSelected() = runTest {
        val c = client()
        assertFalse("client must use HTTP backend, not demo", c.isDemo)
        val h = c.health()
        assertTrue(h.toString(), h is ApiResult.Success)
        assertEquals("ok", (h as ApiResult.Success).value.status)
    }

    @Test fun analyzeScreenshotThenFollowUpChat() = runTest {
        val c = client()
        val conv = UUID.randomUUID().toString()
        val req = AnalyzeRequest(
            requestId = UUID.randomUUID().toString(), mode = AnalysisMode.SCAM_CHECK, clientVersion = "android-0.2.0",
            image = png(), extractedText = "MEGA SALE 90% OFF! Order now at amaz0n-deals.shop", conversationId = conv,
        )
        val r = c.analyze(req)
        assertTrue(r.toString(), r is ApiResult.Success)
        val res = (r as ApiResult.Success).value
        println("ANALYZE -> risk=${res.riskLevel} evidence=${res.evidence.level} findings=${res.findings.map { it.kind to it.title }} sources=${res.sources.map { it.url }} usage=${res.usage}")
        assertEquals(conv, res.conversationId)
        assertEquals(AnalysisMode.SCAM_CHECK, res.mode)
        assertTrue(res.findings.any { it.kind == FindingKind.WARNING_SIGN && it.title.contains("amaz0n-deals.shop") })
        assertTrue(res.sources.all { it.url.startsWith("https://") })
        assertTrue(res.limitations.isNotEmpty())

        val chat = c.chat(ChatRequest(conv, "Why is the discount suspicious?", AnalysisMode.SCAM_CHECK,
            listOf(ChatMessage(ChatRole.ASSISTANT, res.summary))))
        assertTrue(chat.toString(), chat is ApiResult.Success)
        println("CHAT -> ${(chat as ApiResult.Success).value.reply}")
        assertEquals(conv, chat.value.conversationId)
    }

    @Test fun everyModeDecodes() = runTest {
        val c = client()
        for (m in AnalysisMode.entries) {
            val r = c.analyze(AnalyzeRequest(UUID.randomUUID().toString(), m, clientVersion = "android-0.2.0", userText = "The Eiffel Tower is 330 m tall."))
            assertTrue("$m: $r", r is ApiResult.Success)
        }
    }

    @Test fun badTokenMapsToCredentialsMessage() = runTest {
        val r = client("wrong").analyze(AnalyzeRequest("x", AnalysisMode.SUMMARIZE, clientVersion = "a", userText = "hi"))
        assertTrue(r.toString(), r is ApiResult.Failure)
        val f = (r as ApiResult.Failure).failure as ApiFailure.Http
        assertEquals(401, f.code)
        assertEquals("Missing or invalid API token.", f.serverMessage)
        println("401 -> ${f.userMessage}")
    }

    @Test fun emptyRequestShowsServerMessage() = runTest {
        val r = client().analyze(AnalyzeRequest("x", AnalysisMode.SUMMARIZE, clientVersion = "a"))
        val f = (r as ApiResult.Failure).failure as ApiFailure.Http
        assertEquals(400, f.code)
        println("400 -> ${f.userMessage}")
        assertTrue(f.userMessage.startsWith("Nothing to analyse"))
    }
}
