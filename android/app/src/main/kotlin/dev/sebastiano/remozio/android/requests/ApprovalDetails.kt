package dev.sebastiano.remozio.android.requests

import dev.sebastiano.remozio.android.ui.alignLabelToStart
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import dev.remozio.phone.requests.TrackedRequestStatus
import dev.remozio.protocol.*
import dev.sebastiano.remozio.android.R
import dev.sebastiano.remozio.android.ui.commandStyle
import dev.sebastiano.remozio.android.ui.OutlinedButton
import dev.sebastiano.remozio.android.ui.TextButton

/** The facts that help to answer come first. Everything else that the Mac captured is behind one more button. */
internal fun LazyListScope.approvalDetails(
    capture: CommandCapturePayload,
    requester: ApprovalRequester,
    status: TrackedRequestStatus,
    reference: String,
    technical: Boolean,
    raw: Boolean,
    onTechnical: () -> Unit,
    onRaw: () -> Unit,
) {
    item {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            // The sheet already names a short chain in full.
            if (requester.chain.size > 3) Fact(R.string.approval_started_by, requester.chain.joinToString(", "))
            if (capture.ancestry.completeness != AncestryCompleteness.COMPLETE) Text(stringResource(R.string.approval_chain_incomplete),
                style = MaterialTheme.typography.bodySmall)
            // The technical details name a developer that the Mac confirmed. Only the other cases are a warning.
            if (capture is CommandCapture) when (capture.requester.signing.status) {
                CapturedSigningStatus.VALIDATED -> null
                CapturedSigningStatus.UNSIGNED -> R.string.approval_developer_unsigned
                CapturedSigningStatus.AD_HOC -> R.string.approval_developer_ad_hoc
                CapturedSigningStatus.INVALID -> R.string.approval_developer_invalid
                CapturedSigningStatus.UNAVAILABLE -> R.string.approval_developer_unavailable
            }?.let { Fact(R.string.approval_developer, stringResource(it), MaterialTheme.colorScheme.error) }
            capture.unverifiedRationale?.let { Fact(R.string.approval_rationale, ByteText.quoted(it.encodeToByteArray())) }
            TextButton(onClick = onTechnical, modifier = Modifier.alignLabelToStart()) {
                Text(stringResource(if (technical) R.string.approval_hide_technical else R.string.approval_technical))
            }
        }
    }
    if (!technical) return
    item { RequestStatusCard(status) }
    item {
        Heading(R.string.effective_environment)
        if (capture.environment.isEmpty()) Text(stringResource(R.string.empty_environment))
    }
    itemsIndexed(capture.environment) { _, value ->
        val name = commandArgumentText(value.name.copyBytes())
        val content = commandArgumentText(value.value.copyBytes())
        Text("$name=$content", style = commandStyle(14))
    }
    if (capture is LinuxCommandCapture) item { Text(stringResource(R.string.linux_frontend_notice)) }
    item { Section(R.string.target_credentials) { TextValue(R.string.user_name_label, capture.target.observedName, false) } }
    item {
        Text(stringResource(R.string.command_request_reference, reference))
        TextButton(onClick = onRaw, modifier = Modifier.alignLabelToStart()) {
            Text(stringResource(if (raw) R.string.hide_exact_bytes else R.string.show_exact_bytes))
        }
        BytesValue(R.string.executable_label, capture.executable.path, raw)
        BytesValue(R.string.directory_label, capture.directory.path, raw)
        Section(R.string.target_credentials) {
            Numeric(R.string.uid_label, capture.target.uid.toString())
            Numeric(R.string.gid_label, capture.target.gid.toString())
            Numeric(R.string.groups_label, capture.target.supplementaryGroups.joinToString(", ").ifEmpty { stringResource(R.string.none_label) })
        }
    }
    if (raw) {
        itemsIndexed(capture.arguments) { index, value ->
            Value(stringResource(R.string.argument_index, index), value.copyBytes(), true)
        }
        itemsIndexed(capture.environment) { index, entry ->
            Section(R.string.effective_environment) {
                Text(stringResource(R.string.environment_index, index + 1))
                BytesValue(R.string.name_label, entry.name, true)
                BytesValue(R.string.value_label, entry.value, true)
                Text(stringResource(if (entry.source == EnvironmentSource.MINIMAL) R.string.minimal_environment else R.string.requested_environment))
            }
        }
    }
    val layout = capture.stdioLayout
    val linuxRequester = (capture as? LinuxCommandCapture)?.let(::linuxRequesterPresentation)
    if (layout != null) {
        item {
            Section(R.string.command_streams) {
                Text(stringResource(R.string.stream_observation_notice), style = MaterialTheme.typography.bodySmall)
                if (capture.ioMode == CommandIOMode.PTY) Text(stringResource(R.string.private_terminal_routing))
            }
        }
        inspectedCommandStreams(capture).forEach { inspected ->
            item {
                Section(inspected.role.title) {
                    Text(stringResource(if (inspected.routedToPrivateTerminal) R.string.stream_private_terminal else R.string.stream_original_source),
                        style = MaterialTheme.typography.titleSmall)
                    StreamDetails(inspected.stream, raw)
                    if (inspected.role == InspectedStreamRole.INPUT && inspected.stream.source.kind != CommandInputKind.NULL) {
                        Text(stringResource(R.string.input_not_captured), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
        item {
            Section(R.string.caller_control_terminal) {
                val terminal = layout.terminal
                if (terminal == null) Text(stringResource(if (capture.ioMode == CommandIOMode.PTY)
                    R.string.caller_terminal_absent_pty else R.string.caller_terminal_absent_pipes))
                else {
                    Text(stringResource(R.string.caller_terminal_settings), style = MaterialTheme.typography.bodySmall)
                    StreamDetails(terminal.stream, raw)
                    Numeric(R.string.session_id, terminal.sessionID.toString())
                    Numeric(R.string.terminal_device, terminal.terminalDevice.toString())
                }
            }
        }
    }
    item {
        Section(R.string.input_and_lifetime) {
            if (layout == null) {
                Text(stringResource(when (capture.input.kind) {
                    CommandInputKind.NULL -> R.string.input_null
                    CommandInputKind.PIPE -> R.string.input_pipe
                    CommandInputKind.FILE -> R.string.input_file
                    CommandInputKind.TTY -> R.string.input_tty
                    CommandInputKind.PTY -> R.string.input_pty
                    CommandInputKind.SOCKET -> R.string.input_socket
                    CommandInputKind.DIRECTORY -> R.string.input_directory
                    CommandInputKind.DEVICE -> R.string.input_device
                    CommandInputKind.OTHER -> R.string.input_other
                }))
                if (capture.input.kind != CommandInputKind.NULL) Text(stringResource(R.string.input_not_captured))
                BytesValue(R.string.input_path, capture.input.observedPath, raw)
            }
            Text(stringResource(if (capture.ioMode == CommandIOMode.PTY) R.string.io_pty else R.string.io_pipes))
            Text(stringResource(if (capture.disconnectBehavior == StartedCommandDisconnect.TERMINATE) R.string.disconnect_terminate else R.string.disconnect_continue))
        }
    }
    if (capture is CommandCapture) item {
        Section(R.string.requester) {
            BytesValue(R.string.requester_executable, capture.requester.executablePath, raw)
            Numeric(R.string.real_uid, capture.requester.realUID.toString())
            Numeric(R.string.effective_uid, capture.requester.effectiveUID.toString())
            Numeric(R.string.pid_label, capture.requester.pid.toString())
            Numeric(R.string.pid_version, capture.requester.pidVersion.toString())
            Text(stringResource(when (capture.requester.signing.status) {
                CapturedSigningStatus.UNSIGNED -> R.string.signing_unsigned
                CapturedSigningStatus.AD_HOC -> R.string.signing_ad_hoc
                CapturedSigningStatus.VALIDATED -> R.string.signing_validated
                CapturedSigningStatus.INVALID -> R.string.signing_invalid
                CapturedSigningStatus.UNAVAILABLE -> R.string.signing_unavailable
            }), style = MaterialTheme.typography.titleSmall)
            TextValue(R.string.signing_identifier, capture.requester.signing.identifier, raw)
            TextValue(R.string.signing_team, capture.requester.signing.team, raw)
            Numeric(R.string.session_id, capture.requester.sessionID?.toString())
            BytesValue(R.string.tty_path, capture.requester.ttyPath, raw)
        }
    }
    if (linuxRequester != null) {
        item {
            Section(R.string.linux_requester) {
                Text(stringResource(R.string.linux_frontend_notice), style = MaterialTheme.typography.bodySmall)
                LinuxFields(linuxRequester.observations, raw)
            }
        }
        item {
            Section(R.string.linux_frontend_policy) {
                Text(stringResource(R.string.linux_policy_assertion_notice), style = MaterialTheme.typography.bodySmall)
                LinuxFields(linuxRequester.policy, raw)
            }
        }
        item {
            Section(R.string.linux_scoped_identity) {
                Text(stringResource(R.string.linux_scope_notice), style = MaterialTheme.typography.bodySmall)
                LinuxFields(linuxRequester.scope, raw)
            }
        }
    }
    item {
        Section(R.string.process_ancestry) {
            commandAncestryNotices(capture).forEach { Text(stringResource(it)) }
            Text(stringResource(R.string.ancestry_identity_limit), style = MaterialTheme.typography.bodySmall)
        }
    }
    itemsIndexed(capture.ancestry.entries) { index, ancestor ->
        Column(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.ancestor_index, index + 1), style = MaterialTheme.typography.titleSmall)
                BytesValue(R.string.requester_executable, ancestor.executablePath, raw)
                Numeric(R.string.pid_label, ancestor.pid.toString())
                Numeric(R.string.pid_version, ancestor.pidVersion.toString())
                Numeric(R.string.uid_label, ancestor.uid.toString())
            }
        }
    }
    if (capture.unverifiedRationale != null) item {
        Section(R.string.unverified_rationale) { TextValue(R.string.caller_explanation, capture.unverifiedRationale, raw) }
    }
    item {
        Section(R.string.binding_details) {
            Identity(R.string.executable_identity, capture.executable.identity)
            Numeric(R.string.executable_sha256, ByteText.hex(capture.executable.sha256.copyBytes()))
            Identity(R.string.directory_identity, capture.directory.identity)
            if (layout == null) {
                Identity(R.string.input_identity, capture.input.identity)
                Numeric(R.string.input_binding, capture.input.streamBinding?.copyBytes()?.let(ByteText::hex))
            } else Numeric(R.string.terminal_routing_mask, layout.ptyMask.toString())
            if (capture is CommandCapture) Numeric(R.string.code_directory_hash, capture.requester.signing.cdHash?.copyBytes()?.let(ByteText::hex))
            Numeric(R.string.submission_id, ByteText.hex(capture.submission.id.copyBytes()))
            Numeric(R.string.submission_nonce, ByteText.hex(capture.submission.nonce.copyBytes()))
            Numeric(R.string.caller_binding, ByteText.hex(capture.submission.callerBinding.copyBytes()))
        }
    }
}

@Composable
private fun LinuxFields(fields: List<LinuxInspectionField>, raw: Boolean) {
    fields.forEach { field ->
        when (field) {
            is LinuxInspectionField.Bytes -> BytesValue(field.label, field.value, raw)
            is LinuxInspectionField.Hex -> Numeric(field.label, ByteText.hex(field.value.copyBytes()))
            is LinuxInspectionField.Text -> TextValue(field.label, field.value, raw)
            is LinuxInspectionField.Number -> Numeric(field.label,
                if (field.label == R.string.groups_label && field.value.isNullOrEmpty()) stringResource(R.string.none_label) else field.value)
            is LinuxInspectionField.Identity -> Identity(field.label, field.value)
        }
    }
}

@Composable
private fun StreamDetails(stream: CapturedCommandStream, raw: Boolean) {
    Text(stringResource(when (stream.source.kind) {
        CommandInputKind.NULL -> R.string.stream_source_null
        CommandInputKind.PIPE -> R.string.stream_source_pipe
        CommandInputKind.FILE -> R.string.stream_source_file
        CommandInputKind.TTY -> R.string.stream_source_tty
        CommandInputKind.PTY -> R.string.stream_source_pty
        CommandInputKind.SOCKET -> R.string.stream_source_socket
        CommandInputKind.DIRECTORY -> R.string.stream_source_directory
        CommandInputKind.DEVICE -> R.string.stream_source_device
        CommandInputKind.OTHER -> R.string.stream_source_other
    }))
    Text(stringResource(when (stream.access) {
        CommandStreamAccess.READ_ONLY -> R.string.stream_access_read
        CommandStreamAccess.WRITE_ONLY -> R.string.stream_access_write
        CommandStreamAccess.READ_WRITE -> R.string.stream_access_read_write
    }))
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(R.string.stream_flags), style = MaterialTheme.typography.labelLarge)
        if (stream.flags.wireValue == 0uL) Text(stringResource(R.string.none_label))
        if (stream.flags.append) Text(stringResource(R.string.stream_flag_append))
        if (stream.flags.nonblocking) Text(stringResource(R.string.stream_flag_nonblocking))
        if (stream.flags.asynchronous) Text(stringResource(R.string.stream_flag_asynchronous))
        if (stream.flags.synchronous) Text(stringResource(R.string.stream_flag_synchronous))
    }
    BytesValue(R.string.stream_observed_path, stream.source.observedPath, raw)
    Identity(R.string.stream_identity, stream.source.identity)
    Numeric(R.string.stream_binding, stream.source.streamBinding?.copyBytes()?.let(ByteText::hex))
}

/** TalkBack reads the label and the value together. */
@Composable
private fun Fact(label: Int, value: String, color: Color = Color.Unspecified) {
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(label), Modifier.weight(.42f), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodySmall)
        Text(value, Modifier.weight(.58f), color = color, style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun Heading(title: Int) {
    Text(stringResource(title), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
}
@Composable
private fun Section(title: Int, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Heading(title)
        content()
        HorizontalDivider()
    }
}
@Composable
private fun BytesValue(label: Int, value: CborValue.Bytes?, raw: Boolean) = Value(stringResource(label), value?.copyBytes(), raw)
@Composable
private fun TextValue(label: Int, value: String?, raw: Boolean) = Value(stringResource(label), value?.encodeToByteArray(), raw)
@Composable
private fun Value(label: String, bytes: ByteArray?, raw: Boolean, modifier: Modifier = Modifier) {
    Column(modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge)
        Text(bytes?.let(ByteText::quoted) ?: stringResource(R.string.not_available),
            style = commandStyle(14).copy(textDirection = TextDirection.ContentOrLtr))
        if (raw && bytes != null) {
            Text(stringResource(R.string.exact_bytes_label), style = MaterialTheme.typography.labelSmall)
            Text(ByteText.hex(bytes).ifEmpty { stringResource(R.string.zero_bytes) },
                style = commandStyle(13))
        }
    }
}
@Composable
private fun Numeric(label: Int, value: String?) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(label), style = MaterialTheme.typography.labelLarge)
        Text(value ?: stringResource(R.string.not_available), style = if (value != null) commandStyle(14) else MaterialTheme.typography.bodyMedium)
    }
}
@Composable
private fun Identity(label: Int, identity: CapturedFileIdentity?) {
    Numeric(label, identity?.let { stringResource(R.string.identity_value, it.device.toString(), it.inode.toString()) })
}
