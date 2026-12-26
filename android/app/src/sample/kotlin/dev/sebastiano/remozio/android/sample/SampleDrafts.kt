package dev.sebastiano.remozio.android.sample

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.sebastiano.remozio.android.ui.*

/** Drafts of two screens, with invented rows. The app does not use them yet. */
@Composable
internal fun SampleHistory() = BandScreen {
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        Band("History", "Up to date 2 minutes ago")
        Row(Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = Side, vertical = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("All Macs", "All types", "All outcomes").forEach { FilterChip(false, {}, { Text(it) }) }
        }
        RowsHeading("Studio Mac")
        @Composable fun row(mark: Mark, result: String, detail: String, time: String) =
            ListRow(result, support = detail, onClick = {}, mark = { StateMark(mark) }, end = { Quiet(time) })
        row(Mark.CHECK, "Approved", "Command · finished", "10:39")
        row(Mark.CROSS, "Denied", "Command · did not run", "10:12")
        row(Mark.CLOCK, "Time ran out", "Command · did not run", "09:47")
        row(Mark.CHECK, "Approved", "Command · failed", "Yesterday")
        row(Mark.DASH, "Cancelled", "Command · did not run", "Yesterday")
        RowsHeading("MacBook Pro")
        row(Mark.CHECK, "Approved", "Command · finished", "24 Dec")
        row(Mark.QUESTION, "Result unknown", "Command", "23 Dec")
    }
}

@Composable
internal fun SampleSettings() = BandScreen {
    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        Band("Settings")
        @Composable fun row(name: String, value: String? = null) = ListRow(name, minHeight = 56.dp, bright = true, onClick = {}, end = {
            if (value != null) Quiet(value)
            StateMark(Mark.CHEVRON, MaterialTheme.colorScheme.onSurfaceVariant)
        })
        row("Notifications", "On")
        row("Alert style", "Urgent")
        row("Send a test")
        row("Local network", "Allowed")
        row("Advanced")
        row("App version", "0.1")
    }
}

@Composable
private fun Quiet(text: String) = Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
