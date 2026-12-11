package com.buglens.app

import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class DiagnoseActivity : AppCompatActivity() {

    private val colors = mapOf(
        "critical" to "#DC2626", "high" to "#EA580C", "medium" to "#CA8A04", "low" to "#2563EB"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "Phone health check"

        val list = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 40, 40, 40)
        }
        setContentView(ScrollView(this).apply { addView(list) })

        val verdict = TextView(this).apply {
            text = "Checking your phone..."
            textSize = 20f
            setTypeface(typeface, Typeface.BOLD)
        }
        list.addView(verdict)

        Thread {
            val findings = Diagnoser.run(this, System.currentTimeMillis() - 24 * 3_600_000L)
            runOnUiThread { show(list, verdict, findings) }
        }.start()
    }

    private fun text(size: Float, value: String, color: Int = Color.DKGRAY, bold: Boolean = false) =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 6, 0, 6)
        }

    private fun show(list: LinearLayout, verdict: TextView, findings: List<Finding>) {
        verdict.text = Explain.verdict(findings)
        val fmt = SimpleDateFormat("MMM d, HH:mm", Locale.getDefault())

        for (f in findings) {
            val plain = Explain.of(this, f)
            val color = Color.parseColor(colors[f.severity] ?: "#666666")
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(0, 44, 0, 8)
            }

            val label = Explain.SEVERITY_WORD[f.severity] ?: f.severity
            val whenText = if (f.time > 0) "  •  ${fmt.format(Date(f.time))}" else ""
            card.addView(text(12f, label.uppercase() + whenText, color, bold = true))
            card.addView(text(17f, plain.headline, Color.BLACK, bold = true))
            card.addView(text(14f, plain.meaning))
            if (plain.advice.isNotEmpty()) {
                card.addView(text(14f, "What you can do: ${plain.advice}", Color.parseColor("#166534")))
            }

            // Technical details for developers (hidden by default)
            val details = TextView(this).apply {
                text = "${f.title}\n${f.summary}\n\n${f.evidence}"
                typeface = Typeface.MONOSPACE
                textSize = 11f
                visibility = View.GONE
                setBackgroundColor(Color.parseColor("#F1F1F1"))
                setPadding(16, 16, 16, 16)
            }
            card.addView(TextView(this).apply {
                text = "▸ Technical details"
                setTextColor(Color.GRAY)
                setPadding(0, 10, 0, 6)
                setOnClickListener {
                    val open = details.visibility == View.GONE
                    details.visibility = if (open) View.VISIBLE else View.GONE
                    text = if (open) "▾ Hide technical details" else "▸ Technical details"
                }
            })
            card.addView(details)
            list.addView(card)
        }
    }
}