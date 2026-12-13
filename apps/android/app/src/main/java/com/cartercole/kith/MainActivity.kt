package com.cartercole.kith

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.kith_mobile.HandoffToApprove
import uniffi.kith_mobile.JoinToSign
import uniffi.kith_mobile.KithException

/** One screen at a time, in the order a person meets them. */
sealed interface Screen {
    data object Setup : Screen
    class Opened(val o: Kith.Opened) : Screen
    class Claimed(val id: String, val j: JoinToSign) : Screen
    data object Home : Screen
    class Handoff(val x: HandoffToApprove) : Screen
}

class MainActivity : FragmentActivity() {
    private lateinit var store: Store
    private lateinit var kith: Kith

    private var screen by mutableStateOf<Screen>(Screen.Setup)
    private var busy by mutableStateOf<String?>(null)
    private var note by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store(this)
        kith = Kith(this, store)
        if (store.joined && DeviceKey.exists()) screen = Screen.Home
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { App() } } }
    }

    /** Run [work] off the main thread, showing [what] meanwhile and any failure after. */
    private fun run(what: String, work: suspend () -> Unit) {
        busy = what
        note = null
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { work() }
            } catch (e: KithException) {
                note = e.message
            } catch (e: Exception) {
                note = e.message ?: e.toString()
            } finally {
                busy = null
            }
        }
    }

    private fun strongBiometric(): Boolean =
        BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    @Composable
    private fun App() {
        Column(
            Modifier.fillMaxSize().padding(24.dp).verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text("Kith", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
            when (val s = screen) {
                Screen.Setup -> Setup()
                is Screen.Opened -> Opened(s.o)
                is Screen.Claimed -> Claimed(s.id, s.j)
                Screen.Home -> Home()
                is Screen.Handoff -> Handoff(s.x)
            }
            busy?.let { Text(it, color = MaterialTheme.colorScheme.secondary) }
            note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }

    @Composable
    private fun Setup() {
        var hub by remember { mutableStateOf(store.hub ?: "https://") }
        var name by remember { mutableStateOf(android.os.Build.MODEL ?: "phone") }
        Text("Add this phone to your Kith identity. Its key stays in the phone's secure hardware, and every use of it takes your fingerprint.")
        if (!strongBiometric()) {
            Text("Enroll a fingerprint in Settings first: this app needs a strong biometric.", color = MaterialTheme.colorScheme.error)
        }
        OutlinedTextField(hub, { hub = it }, label = { Text("Your hub") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(name, { name = it }, label = { Text("Name for this phone") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Button(enabled = busy == null && strongBiometric() && hub.startsWith("https://"), onClick = {
            run("Making this phone's key…") {
                val o = kith.openJoin(hub, name.trim().ifEmpty { "phone" })
                screen = Screen.Opened(o)
                busy = "Waiting for the browser (the link works for 15 minutes)…"
                val j = kith.awaitClaim(o.id)
                screen = Screen.Claimed(o.id, j)
            }
        }) { Text("Join an identity") }
    }

    @Composable
    private fun Opened(o: Kith.Opened) {
        Text("Open this link in a browser signed in to your identity, on your computer or on this phone:")
        SelectionContainer { Text(o.url, fontFamily = FontFamily.Monospace) }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(onClick = {
                startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, o.url), "Send the link"))
            }) { Text("Share link") }
            OutlinedButton(onClick = { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(o.url))) }) { Text("Open here") }
        }
        Text("This phone's code is", style = MaterialTheme.typography.labelLarge)
        Text(o.code, style = MaterialTheme.typography.headlineSmall, fontFamily = FontFamily.Monospace)
        Text("The page shows the same code. The key is in the ${o.where.label}.", style = MaterialTheme.typography.bodySmall)
    }

    @Composable
    private fun Claimed(id: String, j: JoinToSign) {
        Text("${j.did()} wants to add this phone. It has ${j.deviceCount()} device${if (j.deviceCount() == 1u) "" else "s"} now.")
        Text("Join only if that is your identity and you opened the link yourself.", style = MaterialTheme.typography.bodySmall)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(enabled = busy == null, onClick = {
                run("Waiting for the approval in the browser…") {
                    kith.finishJoin(id, j)
                    screen = Screen.Home
                }
            }) { Text("Join with fingerprint") }
            OutlinedButton(onClick = { kith.forget(); screen = Screen.Setup }) { Text("Cancel") }
        }
    }

    @Composable
    private fun Home() {
        var last by remember { mutableStateOf<String?>(null) }
        Text("Signed in to", style = MaterialTheme.typography.labelLarge)
        SelectionContainer { Text(store.did ?: "", fontFamily = FontFamily.Monospace) }
        Text("as device ${store.deviceId} (${store.name}), hardware key at AAL 3, in the ${runCatching { DeviceKey.where().label }.getOrDefault("key store")}, at ${store.hub}.", style = MaterialTheme.typography.bodySmall)
        Button(enabled = busy == null, modifier = Modifier.fillMaxWidth(), onClick = {
            note = null
            GmsBarcodeScanning.getClient(this@MainActivity).startScan()
                .addOnSuccessListener { code ->
                    val url = code.rawValue ?: return@addOnSuccessListener
                    run("Reading the sign-in request…") { screen = Screen.Handoff(kith.scanned(url)) }
                }
                .addOnFailureListener { note = it.message }
        }) { Text("Sign in on a computer: scan its code") }
        OutlinedButton(enabled = busy == null, modifier = Modifier.fillMaxWidth(), onClick = {
            run("Signing in…") {
                val t = kith.signIn()
                last = "Signed in at AAL ${t.aal} (${t.amr}), for ${t.expiresIn / 60} minutes."
            }
        }) { Text("Test a sign-in") }
        last?.let { Text(it) }
        OutlinedButton(onClick = { kith.forget(); screen = Screen.Setup }) {
            Text("Forget this phone")
        }
        Text("Forgetting deletes the key here. Revoke the device from your account page too.", style = MaterialTheme.typography.bodySmall)
    }

    @Composable
    private fun Handoff(x: HandoffToApprove) {
        val app = x.clientName() ?: "your account page"
        Text("Sign in to $app on another device?", style = MaterialTheme.typography.titleMedium)
        Text("Computer: ${x.browser()} at ${x.ip()}" + if (x.ip() == x.phoneIp()) " (the same network as this phone)" else "")
        Text("Approve only if you scanned this code from a screen in front of you. Someone who shows you their code could get signed in as you.", style = MaterialTheme.typography.bodySmall)
        if (x.minAal() > x.maxAal()) {
            Text("$app needs a stronger sign-in than a phone can give another device. Sign in on that computer itself.", color = MaterialTheme.colorScheme.error)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(enabled = busy == null && x.minAal() <= x.maxAal(), onClick = {
                run("Approving…") {
                    kith.approve(x)
                    note = null
                    screen = Screen.Home
                }
            }) { Text("Approve with fingerprint") }
            OutlinedButton(enabled = busy == null, onClick = {
                run("Declining…") { kith.deny(x); screen = Screen.Home }
            }) { Text("Deny") }
        }
    }
}
