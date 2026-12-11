package com.buglens.app

import android.content.Context
import android.content.pm.ApplicationInfo

data class PlainText(val headline: String, val meaning: String, val advice: String)

object Explain {

    /** "com.android.settings" -> "Settings" */
    fun appName(context: Context, process: String): String {
        val pkg = process.substringBefore(":").trim()
        return try {
            val pm = context.packageManager
            pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
        } catch (_: Exception) {
            pkg
        }
    }

    private fun isSystemApp(context: Context, process: String): Boolean = try {
        val info = context.packageManager.getApplicationInfo(process.substringBefore(":").trim(), 0)
        info.flags and ApplicationInfo.FLAG_SYSTEM != 0
    } catch (_: Exception) {
        false
    }

    private const val SYSTEM_ADVICE =
        "This is part of Android itself, so it can't be updated from the Play Store. Restart your " +
                "phone and install any system updates (Settings > System > Software update). " +
                "If it keeps happening, report it to your phone's manufacturer."

    val SEVERITY_WORD = mapOf(
        "critical" to "Serious", "high" to "Important", "medium" to "Minor", "low" to "Info"
    )

    fun verdict(findings: List<Finding>): String = when {
        findings.isEmpty() -> "Your phone looks healthy. No problems found in the last 24 hours."
        findings.any { it.severity == "critical" } -> "Your phone had serious problems in the last 24 hours."
        findings.any { it.severity == "high" } -> "Some problems need your attention."
        else -> "Mostly fine. Just a few minor issues."
    }

    fun of(context: Context, f: Finding): PlainText {
        val process = f.title.substringAfter(" in ", "").substringBefore(" (x")
        val app = appName(context, process)
        val times = Regex("""\(x(\d+)\)""").find(f.title)?.groupValues?.get(1)
        val timesText = if (times != null) " ($times times)" else ""

        val result = when (f.kind) {
            "crash" -> PlainText(
                "$app closed unexpectedly$timesText",
                "The app hit an error it couldn't handle, and Android had to close it. " +
                        "Anything you were doing in the app may not have been saved.",
                "Update $app from the Play Store. If it keeps happening, clear its cache " +
                        "(Settings > Apps > $app > Storage) or report it to the developer."
            )
            "anr" -> PlainText(
                "$app froze$timesText",
                "The app stopped responding to your taps for more than 5 seconds, " +
                        "so Android offered to close it.",
                "Wait a few seconds, or close and reopen the app. If it freezes often, " +
                        "update it, restart your phone, or free up storage space."
            )
            "native_crash" -> if ("SI_USER" in f.summary) PlainText(
                "$app was force-stopped$timesText",
                "Another part of the system deliberately stopped this app. " +
                        "This is usually a test or a system action, not a bug in the app.",
                "Nothing to do, unless it keeps happening."
            ) else PlainText(
                "$app crashed in its core code$timesText",
                "A low-level part of the app tried to use memory it shouldn't. " +
                        "This is a serious bug that only the app's developer can fix.",
                "Update the app. If it keeps crashing, report it to the developer " +
                        "and share this report with them."
            )
            "low_memory" -> {
                val count = Regex("""\((\d+)\)""").find(f.title)?.groupValues?.get(1) ?: "Some"
                val biggest = f.summary.substringAfter("Biggest victim: ", "").substringBefore(" (")
                val biggestText = if (biggest.isNotEmpty())
                    " The biggest memory user was ${appName(context, biggest)}." else ""
                val foreground = if (f.severity == "high")
                    " Even the app on your screen was closed." else ""
                PlainText(
                    "Your phone ran low on memory",
                    "Android closed $count apps in the background to free up memory. That's why " +
                            "some apps restart when you switch back to them.$biggestText$foreground",
                    "Close apps you're not using, restart your phone now and then, " +
                            "and uninstall apps you don't need."
                )
            }
            "thermal" -> PlainText(
                "Your phone is too hot",
                "To cool down, Android is slowing the phone, so apps and games may lag " +
                        "and the screen may dim.",
                "Pause gaming, video calls or charging for a while, take off the case, " +
                        "and keep the phone out of direct sunlight."
            )
            "setup" -> PlainText(
                "BugLens needs permission to read crash reports",
                "Without it, BugLens can't see which apps crashed or froze.",
                "Ask a developer to run the ADB commands shown in the technical details."
            )
            else -> PlainText(f.title, f.summary, "")
        }

        // System apps (Bluetooth, Settings, ...) can't be updated from the Play Store
        val appProblem = f.kind in setOf("crash", "anr", "native_crash") && "SI_USER" !in f.summary
        return if (appProblem && isSystemApp(context, process)) result.copy(advice = SYSTEM_ADVICE) else result
    }
}