package com.buglens.app

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.DropBoxManager
import android.os.PowerManager

data class Finding(
    val severity: String, val kind: String, val title: String,
    val time: Long, val summary: String, val evidence: String
)

object Diagnoser {
    private val SEVERITY_ORDER = listOf("critical", "high", "medium", "low")

    private val DROPBOX_TAGS = mapOf(
        "data_app_crash" to "crash", "system_app_crash" to "crash", "system_server_crash" to "crash",
        "data_app_anr" to "anr", "system_app_anr" to "anr", "system_server_anr" to "anr",
        "data_app_native_crash" to "native_crash", "system_app_native_crash" to "native_crash",
    )

    fun run(context: Context, sinceMs: Long): List<Finding> {
        val out = mutableListOf<Finding>()
        out += dropBox(context, sinceMs)
        out += lowMemoryKills(context, sinceMs)
        out += thermal(context)
        return out.sortedBy { SEVERITY_ORDER.indexOf(it.severity) }
    }

    // ---------- crashes, ANRs, native crashes from DropBox ----------
    private fun dropBox(context: Context, sinceMs: Long): List<Finding> {
        val dbm = context.getSystemService(DropBoxManager::class.java)
        val raw = mutableListOf<Finding>()
        try {
            for ((tag, kind) in DROPBOX_TAGS) {
                var t = sinceMs
                while (true) {
                    val entry = dbm.getNextEntry(tag, t) ?: break
                    t = entry.timeMillis
                    val text = entry.getText(64 * 1024).orEmpty()
                    entry.close()
                    raw += parse(kind, t, text)
                }
            }
        } catch (se: SecurityException) {
            return listOf(Finding("low", "setup", "DropBox access denied", 0,
                "Grant permissions with:\nadb shell pm grant com.buglens.app android.permission.READ_LOGS\n" +
                        "adb shell appops set com.buglens.app GET_USAGE_STATS allow", se.message.orEmpty()))
        }
        // group identical problems into one card
        return raw.groupBy { Triple(it.kind, it.title, it.summary) }.values.map { group ->
            val first = group.minBy { it.time }
            if (group.size == 1) first else first.copy(title = "${first.title} (x${group.size})")
        }
    }

    private fun parse(kind: String, time: Long, text: String): Finding {
        val head = text.substringBefore("\n\n")
        val body = text.substringAfter("\n\n", "")
        val headers = head.lines().mapNotNull { line ->
            val i = line.indexOf(": ")
            if (i > 0) line.substring(0, i) to line.substring(i + 2) else null
        }.toMap()
        val process = headers["Process"] ?: "unknown"
        val evidence = text.lines().take(30).joinToString("\n")

        return when (kind) {
            "crash" -> {
                val lines = body.lines()
                val exception = lines.firstOrNull { it.isNotBlank() }.orEmpty().trim()
                val cause = lines.lastOrNull { it.startsWith("Caused by:") }
                    ?.removePrefix("Caused by:")?.trim()
                Finding("critical", kind, "App crash in $process", time,
                    exception + (cause?.let { "  |  Root cause: $it" } ?: ""), evidence)
            }
            "anr" -> {
                val subject = text.lines().firstOrNull { it.startsWith("Subject: ") }
                    ?.removePrefix("Subject: ") ?: "Application Not Responding"
                val reason = subject.substringBefore(" for MotionEvent(").substringBefore(" for KeyEvent(")
                Finding("high", kind, "ANR in $process", time, reason, evidence)
            }
            else -> {
                val signal = text.lines().map { it.trim() }
                    .firstOrNull { it.startsWith("signal ") } ?: "Native crash"
                val note = if ("SI_USER" in signal)
                    "  |  Note: signal was sent by another process (kill), not a real memory fault" else ""
                val frames = text.lines()
                    .filter { l -> l.trim().let { it.startsWith("signal ") || it.startsWith("#") } }
                    .take(12).joinToString("\n")
                val severity = if ("SI_USER" in signal) "low" else "critical"
                Finding(severity, kind, "Native crash in $process", time, signal + note,
                    frames.ifEmpty { evidence })
            }
        }
    }

    // ---------- low-memory kills from ApplicationExitInfo ----------
    private fun lowMemoryKills(context: Context, sinceMs: Long): List<Finding> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return emptyList()
        val am = context.getSystemService(ActivityManager::class.java)
        val kills = mutableListOf<ApplicationExitInfo>()
        for (app in context.packageManager.getInstalledApplications(0)) {
            try {
                kills += am.getHistoricalProcessExitReasons(app.packageName, 0, 10)
                    .filter { it.reason == ApplicationExitInfo.REASON_LOW_MEMORY && it.timestamp >= sinceMs }
            } catch (_: SecurityException) {
            }
        }
        if (kills.isEmpty()) return emptyList()

        val foreground = kills.filter {
            it.importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE
        }
        val biggest = kills.maxBy { it.rss }
        val severity = when {
            foreground.isNotEmpty() -> "high"
            kills.size >= 5 -> "medium"
            else -> "low"
        }
        val summary = "${kills.size} process(es) killed for low memory. Biggest victim: " +
                "${biggest.processName} (${biggest.rss / 1024} MB RSS) - likely the memory hog." +
                if (foreground.isNotEmpty()) "  |  ${foreground.size} foreground/visible kill(s) - the user would notice this!" else ""
        val evidence = kills.sortedByDescending { it.rss }.take(15).joinToString("\n") {
            "${it.processName}  pid=${it.pid}  importance=${it.importance}  rss=${it.rss / 1024}MB  ${it.description ?: ""}"
        }
        return listOf(Finding(severity, "low_memory", "Low-memory kills (${kills.size})",
            kills.minOf { it.timestamp }, summary, evidence))
    }

    // ---------- thermal ----------
    private fun thermal(context: Context): List<Finding> {
        val status = context.getSystemService(PowerManager::class.java).currentThermalStatus
        if (status == PowerManager.THERMAL_STATUS_NONE) return emptyList()
        val names = listOf("NONE", "LIGHT", "MODERATE", "SEVERE", "CRITICAL", "EMERGENCY", "SHUTDOWN")
        val name = names.getOrElse(status) { "$status" }
        val severity = when (status) { 1 -> "low"; 2 -> "medium"; 3 -> "high"; else -> "critical" }
        return listOf(Finding(severity, "thermal", "Thermal throttling: $name", 0,
            "Device thermal status is $name ($status/6). The system throttles CPU/GPU, so apps slow down.",
            "PowerManager.getCurrentThermalStatus() = $status"))
    }
}