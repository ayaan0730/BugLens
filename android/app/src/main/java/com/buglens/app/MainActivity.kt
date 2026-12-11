package com.buglens.app
import android.content.Intent
import android.annotation.SuppressLint
import android.content.Context
import android.os.Bundle
import android.os.PowerManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {

    private var leakedWakeLock: PowerManager.WakeLock? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 160, 48, 48)
        }
        layout.addView(TextView(this).apply {
            text = "BugLens fault injector"
            textSize = 22f
        })

        fun addButton(label: String, action: () -> Unit) {
            layout.addView(Button(this).apply {
                text = label
                setOnClickListener { action() }
            })
        }

        addButton("1. Java crash") { javaCrash() }
        addButton("2. ANR (freeze UI 20s)") { Thread.sleep(20_000) }
        addButton("3. Native crash (SIGSEGV)") { crashNative() }
        addButton("4. Leak a wakelock") { leakWakeLock() }
        addButton("5. Memory hog (native)") { memoryHog() }
        addButton("6. Diagnose this device") {
            startActivity(Intent(this, DiagnoseActivity::class.java))
        }

        setContentView(layout)
    }

    // 1) Uncaught exception with a "Caused by" chain
    private fun javaCrash() {
        val cart: List<String>? = null
        try {
            cart!!.size
        } catch (e: NullPointerException) {
            throw IllegalStateException("BugLens test: checkout failed", e)
        }
    }

    // 4) Acquire a partial wakelock and never release it
    @SuppressLint("WakelockTimeout")
    private fun leakWakeLock() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        leakedWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "BugLens:LeakyWakelock")
            .apply { acquire() }
        Toast.makeText(this, "Wakelock acquired and never released", Toast.LENGTH_SHORT).show()
    }

    // 5) Eat 100 MB of native memory every 200 ms until lmkd kills things
    private fun memoryHog() {
        Toast.makeText(this, "Eating memory...", Toast.LENGTH_SHORT).show()
        Thread {
            while (true) {
                eatMemoryNative(100)
                Thread.sleep(200)
            }
        }.start()
    }

    private external fun crashNative()
    private external fun eatMemoryNative(mb: Int)

    companion object {
        init {
            System.loadLibrary("app")
        }
    }
}